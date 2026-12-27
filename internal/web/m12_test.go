package web

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/store"
)

// postWebRTCBodyRaw 用 Bearer Token 直接向 /api/ingest/webrtc 发已序列化的 JSON。
func postWebRTCBodyRaw(t *testing.T, srv *httptest.Server, body []byte, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("POST", srv.URL+"/api/ingest/webrtc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// postWebRTCBody 用 Bearer Token 直接向 /api/ingest/webrtc 发原始 JSON。
func postWebRTCBody(t *testing.T, srv *httptest.Server, body string, token string) *http.Response {
	return postWebRTCBodyRaw(t, srv, []byte(body), token)
}

// TestEnvRegistrationAndIngestGate M12 环境登记与采集准入：
// 未登记租户的 WebRTC 上报 403；登记后 202 入库。
func TestEnvRegistrationAndIngestGate(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/envgate.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.ServerConfig{
		Admin: config.AdminConfig{SessionHours: 12, MasterKey: testMasterKey},
		WebRTC: config.WebRTCConfig{
			Enabled: true,
			Tokens: []config.WebRTCToken{
				// Token 未绑定固定租户：由上报载荷携带 project/env（start.bat 场景）
				{Name: "probe", Token: "probe-tok"},
			},
		},
	}
	svc, err := auth.NewService(st, cfg.Admin)
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rt := server.NewRuntime(st, cfg)
	ts := httptest.NewServer(New(st, Options{Admin: svc, ServerConfig: cfg, IngestWebRTC: rt.IngestWebRTC}))
	t.Cleanup(ts.Close)
	super := superLogin(t, ts, pw)

	// 1. 未登记租户上报 → 403
	body := `{"clientId":"win-seat-1","project":"demo","env":"prod","callId":"c-env-1",
		"sip":[{"tsMs":1,"dir":"out","raw":"INVITE sip:x SIP/2.0\r\nCall-ID: c-env-1\r\n\r\n"}]}`
	if resp := postWebRTCBody(t, ts, body, "probe-tok"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("未登记租户上报应 403, got %d", resp.StatusCode)
	}

	// 2. 超管创建项目 + 环境
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/projects", super, map[string]any{"name": "demo"}, true); resp.StatusCode != 201 {
		t.Fatalf("创建项目失败: %d", resp.StatusCode)
	}
	if resp, out := doJSON(t, ts, "POST", "/api/admin/envs", super, map[string]any{"project": "demo", "env": "prod", "displayName": "生产"}, true); resp.StatusCode != 201 || out["env"] != "prod" {
		t.Fatalf("登记环境失败: %d %+v", resp.StatusCode, out)
	}
	// 项目管理员不能登记环境（404）
	pm := newProjectAdmin(t, ts, super, "pmEnv", "demo")
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/envs", pm, map[string]any{"project": "demo", "env": "lab"}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员登记环境应 404, got %d", resp.StatusCode)
	}

	// 3. 登记后同一载荷 → 202 入库
	if resp := postWebRTCBody(t, ts, body, "probe-tok"); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("登记后上报应 202, got %d", resp.StatusCode)
	}
	msgs, err := st.ListMsgsByCall("c-env-1")
	if err != nil || len(msgs) != 1 {
		t.Fatalf("消息应落库 demo/prod: n=%d err=%v", len(msgs), err)
	}
}

// TestWebRTCTokenBoundTenantWins Token 绑定固定租户时忽略载荷 project/env（防伪造）。
func TestWebRTCTokenBoundTenantWins(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/envs2.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.EnsureProjectEnv("fixed", "prod", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	cfg := config.ServerConfig{WebRTC: config.WebRTCConfig{Enabled: true,
		Tokens: []config.WebRTCToken{{Name: "fixed", Token: "fix-tok", Project: "fixed", Env: "prod"}}}}
	rt := server.NewRuntime(st, cfg)
	srv := httptest.NewServer(New(st, Options{ServerConfig: cfg, IngestWebRTC: rt.IngestWebRTC}))
	t.Cleanup(srv.Close)

	forged := `{"clientId":"webrtc-x","project":"evil","env":"evil","callId":"c-forge",
		"sip":[{"tsMs":1,"dir":"out","raw":"INVITE sip:x SIP/2.0\r\nCall-ID: c-forge\r\n\r\n"}]}`
	if resp := postWebRTCBody(t, srv, forged, "fix-tok"); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("绑定租户的 Token 上报应 202, got %d", resp.StatusCode)
	}
	msgs, err := st.ListMsgsByCall("c-forge")
	if err != nil || len(msgs) != 1 || msgs[0].Project != "fixed" {
		t.Fatalf("载荷租户应被忽略并按 Token 绑定落库: %+v err=%v", msgs, err)
	}
}

// TestWebRTCCaptureIPRecorded 采集端 IP（M12）：WebRTC 上报按 HTTP 链路对端
// 地址登记 agents.capture_ip，采集点视图透出 captureIp。
func TestWebRTCCaptureIPRecorded(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/capip.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.EnsureProjectEnv("default", "default", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	cfg := config.ServerConfig{WebRTC: config.WebRTCConfig{Enabled: true,
		Tokens: []config.WebRTCToken{{Name: "t", Token: "tok-ip"}}}}
	rt := server.NewRuntime(st, cfg)
	srv := httptest.NewServer(New(st, Options{ServerConfig: cfg, IngestWebRTC: rt.IngestWebRTC}))
	t.Cleanup(srv.Close)

	rawSIP := "INVITE sip:1002@demo SIP/2.0\r\nVia: SIP/2.0/WSS 192.168.1.10:54321;branch=z9hG4bKw1\r\nFrom: <sip:1001@demo>;tag=w1\r\nTo: <sip:1002@demo>\r\nCall-ID: c-cip\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	bodyBytes, _ := json.Marshal(map[string]any{
		"clientId": "seat-cip", "callId": "c-cip",
		"project": "default", "env": "default",
		"sip": []map[string]any{{"tsMs": 1, "dir": "out", "raw": rawSIP}},
	})
	if resp := postWebRTCBodyRaw(t, srv, bodyBytes, "tok-ip"); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("上报应 202, got %d", resp.StatusCode)
	}
	agents, err := st.ListAgentsByTenant("default", "default")
	if err != nil || len(agents) != 1 {
		t.Fatalf("webrtc 上报端应登记为采集点: %+v err=%v", agents, err)
	}
	a := agents[0]
	if a.Source != store.AgentSrcWebRTC {
		t.Fatalf("source=%q, want webrtc", a.Source)
	}
	if a.CaptureIP == "" {
		t.Fatal("capture_ip 应登记为上报 HTTP 链路的对端地址（非空）")
	}
	if parsed := net.ParseIP(a.CaptureIP); parsed == nil {
		t.Fatalf("capture_ip 应为合法 IP: %q", a.CaptureIP)
	}
	if a.CaptureIP != "127.0.0.1" {
		t.Fatalf("httptest 链路对端应是 127.0.0.1: %q", a.CaptureIP)
	}
}

// TestStopResumeCapture M12 停止/恢复采集 API 与心跳下发。
func TestStopResumeCapture(t *testing.T) {
	cfg := settingsConfig()
	ts, st, _, pw := newAdminTestEnv(t, cfg)
	super := superLogin(t, ts, pw)

	// 造一个采集点心跳
	if err := st.UpsertAgentHeartbeat(store.AgentHeartbeatRow{
		Project: "default", Env: "default", AgentID: "ag-1", Host: "h1",
		Status: "capturing", LastSeen: time.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}

	// 停止采集
	if resp, out := doJSON(t, ts, "POST", "/api/admin/envs/default/default/agents/ag-1/capture-stop", super, map[string]any{}, true); resp.StatusCode != 200 || out["captureDisabled"] != true {
		t.Fatalf("停止采集失败: %d %+v", resp.StatusCode, out)
	}
	agents, _ := st.ListAgentsByTenant("default", "default")
	if len(agents) != 1 || !agents[0].CaptureDisabled {
		t.Fatalf("capture_disabled 应落库: %+v", agents)
	}
	// 采集点视图应带 captureDisabled
	resp, out := doJSON(t, ts, "GET", "/api/admin/envs/default/default/agents", super, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET agents=%d", resp.StatusCode)
	}
	list := out["agents"].([]any)
	if len(list) != 1 || !list[0].(map[string]any)["captureDisabled"].(bool) {
		t.Fatalf("AgentView 应透出 captureDisabled: %+v", out)
	}
	// 恢复采集
	if resp, out := doJSON(t, ts, "POST", "/api/admin/envs/default/default/agents/ag-1/capture-resume", super, map[string]any{}, true); resp.StatusCode != 200 || out["captureDisabled"] != false {
		t.Fatalf("恢复采集失败: %d %+v", resp.StatusCode, out)
	}
	agents, _ = st.ListAgentsByTenant("default", "default")
	if agents[0].CaptureDisabled {
		t.Fatal("恢复后 capture_disabled 应为 false")
	}
	// 不存在的 agent → 404
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/envs/default/default/agents/nope/capture-stop", super, map[string]any{}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("不存在的采集点应 404, got %d", resp.StatusCode)
	}
}
