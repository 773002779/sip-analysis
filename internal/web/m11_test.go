package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/store"
)

func TestRuleKBUnifiedAPIAndAgentComponentBindings(t *testing.T) {
	cfg := settingsConfig()
	cfg.Topology.Components = []config.Component{
		{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"10.0.0.10"}, SIPPorts: []int{5060}, AgentID: "host-1"},
	}
	ts, _, _, pw := newAdminTestEnv(t, cfg)
	super := superLogin(t, ts, pw)
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/projects", super, map[string]any{"name": "projA", "displayName": "项目A"}, true); resp.StatusCode != 201 {
		t.Fatalf("create projA=%d", resp.StatusCode)
	}
	pm := newProjectAdmin(t, ts, super, "pmA", "projA")

	// 1. 超管在全局层覆盖内置规则 R-MEDIA-01（改根因与级别）
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/rule-kb/override?project=__global__", super, map[string]any{
		"builtinId": "R-MEDIA-01", "severity": "严重", "rootCause": "全局根因：丢包超 5%", "enabled": true,
	}, true); resp.StatusCode != 200 {
		t.Fatalf("全局覆盖内置规则失败: %d", resp.StatusCode)
	}
	// 项目管理员查本项目规则知识库：自动继承全局覆盖，共 21 条内置规则
	resp, out := doJSON(t, ts, "GET", "/api/admin/rule-kb?project=projA", pm, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET rule-kb=%d", resp.StatusCode)
	}
	items := out["items"].([]any)
	if len(items) != 21 {
		t.Fatalf("应返回 21 条内置规则，got %d", len(items))
	}
	var gotMedia01 map[string]any
	for _, raw := range items {
		m := raw.(map[string]any)
		if m["builtinId"] == "R-MEDIA-01" {
			gotMedia01 = m
		}
	}
	if gotMedia01["origin"] != "global_inherited" || gotMedia01["rootCause"] != "全局根因：丢包超 5%" {
		t.Fatalf("projA 应继承全局覆盖: %+v", gotMedia01)
	}

	// 2. 项目管理员覆盖停用 R-MEDIA-01，再删除恢复继承全局
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/rule-kb/override?project=projA", pm, map[string]any{
		"builtinId": "R-MEDIA-01", "rootCause": "projA 临时停用", "enabled": false,
	}, true); resp.StatusCode != 200 {
		t.Fatalf("项目覆盖失败: %d", resp.StatusCode)
	}
	_, out = doJSON(t, ts, "GET", "/api/admin/rule-kb?project=projA&q=R-MEDIA-01", pm, nil, false)
	item0 := out["items"].([]any)[0].(map[string]any)
	if item0["origin"] != "project_override" || item0["enabled"] != false {
		t.Fatalf("覆盖后应为 project_override 且停用: %+v", item0)
	}
	delID := int64(item0["id"].(float64))
	if resp, _ := doJSON(t, ts, "DELETE", "/api/admin/rule-kb/"+strconv.FormatInt(delID, 10)+"?project=projA", pm, nil, true); resp.StatusCode != 200 {
		t.Fatalf("删除覆盖恢复继承失败: %d", resp.StatusCode)
	}
	_, out = doJSON(t, ts, "GET", "/api/admin/rule-kb?project=projA&q=R-MEDIA-01", pm, nil, false)
	item0 = out["items"].([]any)[0].(map[string]any)
	if item0["origin"] != "global_inherited" || item0["enabled"] != true {
		t.Fatalf("恢复继承后应回到 global_inherited 且启用: %+v", item0)
	}

	// 3. Agent ↔ 组件绑定 API 双向关系
	if resp, _ := doJSON(t, ts, "PUT", "/api/admin/envs/projA/prod/agents/host-1/components", pm, map[string]any{
		"components": []map[string]any{
			{"name": "kamailio", "role": "sip-proxy", "ips": []string{"10.0.0.10"}, "sipPorts": []int{5060}},
			{"name": "freeswitch", "role": "b2bua", "ips": []string{"10.0.0.10"}, "sipPorts": []int{5080}},
		},
	}, true); resp.StatusCode != 200 {
		t.Fatalf("绑定 Agent 组件失败: %d", resp.StatusCode)
	}
	resp, compOut := doJSON(t, ts, "GET", "/api/admin/envs/projA/prod/components", pm, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET components=%d", resp.StatusCode)
	}
	cb := compOut["componentBindings"].(map[string]any)
	if len(cb["kamailio"].([]any)) != 1 || len(cb["freeswitch"].([]any)) != 1 {
		t.Fatalf("componentBindings 应体现 host-1 采集 kamailio 与 freeswitch: %+v", cb)
	}
}

func TestWebRTCIngestCORSTokenAndCallDetail(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/webrtc.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// M12 采集准入：预登记 Token 绑定的租户（生产由管理台先建）。
	if err := st.EnsureProjectEnv("demo", "prod", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	cfg := config.ServerConfig{
		WebRTC: config.WebRTCConfig{
			Enabled:        true,
			AllowedOrigins: []string{"https://softphone.example.com"},
			Tokens: []config.WebRTCToken{
				{Name: "seat-app", Token: "secret-tok-1", Project: "demo", Env: "prod"},
			},
		},
	}
	rt := server.NewRuntime(st, cfg)
	srv := httptest.NewServer(New(st, Options{
		ServerConfig:  cfg,
		IngestWebRTC:  rt.IngestWebRTC,
		WebRTCLimiter: NewAnalyzeLimiter(),
	}))
	t.Cleanup(srv.Close)

	// 1. CORS OPTIONS 预检
	reqOpt, _ := http.NewRequest("OPTIONS", srv.URL+"/api/ingest/webrtc", nil)
	reqOpt.Header.Set("Origin", "https://softphone.example.com")
	respOpt, err := http.DefaultClient.Do(reqOpt)
	if err != nil || respOpt.StatusCode != http.StatusNoContent || respOpt.Header.Get("Access-Control-Allow-Origin") != "https://softphone.example.com" {
		t.Fatalf("OPTIONS 预检失败: resp=%v err=%v", respOpt, err)
	}

	// 2. 错误 Token → 401
	badReq, _ := http.NewRequest("POST", srv.URL+"/api/ingest/webrtc", nil)
	badReq.Header.Set("Authorization", "Bearer wrong")
	respBad, _ := http.DefaultClient.Do(badReq)
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误 Token 应 401，got %d", respBad.StatusCode)
	}

	// 3. 合法 Token 上报明文 SIP + getStats → 202 入库，GET /api/calls/{id} 可查到 webrtcEvents
	now := time.Now().UnixMilli()
	rawSIP := "INVITE sip:1002@demo SIP/2.0\r\nVia: SIP/2.0/WSS 192.168.1.10:54321;branch=z9hG4bKw1\r\nFrom: <sip:1001@demo>;tag=w1\r\nTo: <sip:1002@demo>\r\nCall-ID: webrtc-call-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	bodyBytes, _ := json.Marshal(map[string]any{
		"clientId": "webrtc-1001",
		"host":     "chrome-win",
		"callId":   "webrtc-call-1",
		"sip": []map[string]any{
			{"tsMs": now, "dir": "out", "srcIp": "192.168.1.10", "dstIp": "10.0.0.5", "raw": rawSIP},
		},
		"stats": map[string]any{
			"iceLocalIp": "192.168.1.10", "iceLocalType": "srflx",
			"iceRemoteIp": "10.0.0.5", "iceRemoteType": "host",
			"packetsReceived": 300, "packetsLost": 12, "jitterMs": 24.5, "rttMs": 68.0,
			"concealedSamples": 480, "micMuted": false,
		},
	})
	okReq, _ := http.NewRequest("POST", srv.URL+"/api/ingest/webrtc", bytes.NewReader(bodyBytes))
	okReq.Header.Set("Authorization", "Bearer secret-tok-1")
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Origin", "https://softphone.example.com")
	resp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || out["project"] != "demo" {
		t.Fatalf("WebRTC 上报应 202: status=%d out=%+v", resp.StatusCode, out)
	}
	if err := rt.FinalizeNow("webrtc-call-1"); err != nil {
		t.Fatal(err)
	}

	_, detail := doJSON(t, srv, "GET", "/api/calls/webrtc-call-1", "", nil, false)
	evs, _ := detail["webrtcEvents"].([]any)
	if len(evs) != 1 {
		t.Fatalf("通话详情应透出 1 条 WebRTC 遥测事件: %+v", detail)
	}
}
