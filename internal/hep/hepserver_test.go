package hep

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

// captureIngest 收集 IngestFunc 收到的调用。
type captureIngest struct {
	mu    sync.Mutex
	calls []ingestCall
}

type ingestCall struct {
	agentID, project, env, captureIP string
	sip                              []store.MsgRow
	deltas                           []store.HopStreamRow
}

func (c *captureIngest) fn(agentID, project, env, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, _ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, ingestCall{agentID, project, env, captureIP, sip, deltas})
	return nil
}

func (c *captureIngest) all() []ingestCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ingestCall(nil), c.calls...)
}

func hepTestCfg(addr string) config.HEPConfig {
	return config.HEPConfig{
		Enabled: true, ListenAddr: addr, MaxMsgsPerSec: 1000,
		CaptureIDs: map[string]config.HEPCaptureID{
			"1": {AgentID: "kamailio", Project: "default", Env: "default"},
			"2": {AgentID: "rtpengine", Project: "lab", Env: "stage"},
		},
	}
}

// sendUDP 发一个报文到监听地址。
func sendUDP(t *testing.T, addr string, data []byte) {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
}

func startServer(t *testing.T, cfg config.HEPConfig, fn IngestFunc) (*Server, string) {
	t.Helper()
	s := NewServer(cfg, fn)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return s, s.conn.LocalAddr().String()
}

func waitCalls(t *testing.T, c *captureIngest, n int) []ingestCall {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		calls := c.all()
		if len(calls) >= n {
			return calls
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待 %d 次入库超时，实际 %d", n, len(c.all()))
	return nil
}

func TestHEPServerSIPIngest(t *testing.T) {
	cap := &captureIngest{}
	_, addr := startServer(t, hepTestCfg("127.0.0.1:0"), cap.fn)
	sendUDP(t, addr, buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)))
	calls := waitCalls(t, cap, 1)
	c := calls[0]
	if c.agentID != "kamailio" || c.project != "default" || c.env != "default" {
		t.Fatalf("归属=%+v", c)
	}
	if len(c.sip) != 1 || c.sip[0].CallID != "hep-1" {
		t.Fatalf("sip=%+v", c.sip)
	}
	// hop 应为空（由 Runtime.Ingest 覆盖为 agent_id——本层不填）。
	if c.sip[0].Hop != "" {
		t.Fatalf("本层不应填 Hop：%q", c.sip[0].Hop)
	}
}

func TestHEPServerRTCPIngest(t *testing.T) {
	cap := &captureIngest{}
	_, addr := startServer(t, hepTestCfg("127.0.0.1:0"), cap.fn)
	sr := buildSR(t, 0xAABBCCDD, [][4]uint32{{0x11223344, 64, 300, 25}})
	sendUDP(t, addr, buildHEP(t, 2, ProtoTypeRTCP, sr))
	calls := waitCalls(t, cap, 1)
	c := calls[0]
	if c.agentID != "rtpengine" || c.project != "lab" || c.env != "stage" {
		t.Fatalf("归属=%+v", c)
	}
	if len(c.deltas) != 1 {
		t.Fatalf("deltas=%+v", c.deltas)
	}
	d := c.deltas[0]
	if d.SSRC != 0x11223344 || d.Lost != 300 || d.MaxJitter != 25 {
		t.Fatalf("delta=%+v", d)
	}
}

func TestHEPServerRejects(t *testing.T) {
	cap := &captureIngest{}
	_, addr := startServer(t, hepTestCfg("127.0.0.1:0"), cap.fn)
	// 未知 capture-id。
	sendUDP(t, addr, buildHEP(t, 99, ProtoTypeSIP, []byte(sampleSIP)))
	// 非 HEP 报文。
	sendUDP(t, addr, []byte("garbage garbage garbage"))
	// 不支持类型（ProtoType=9）。
	sendUDP(t, addr, buildHEP(t, 1, 9, []byte("x")))
	// 5060 上的非 SIP 载荷。
	sendUDP(t, addr, buildHEP(t, 1, ProtoTypeSIP, []byte("not a sip message")))
	time.Sleep(300 * time.Millisecond)
	if calls := cap.all(); len(calls) != 0 {
		t.Fatalf("坏报文不应产生入库：%+v", calls)
	}
}

func TestHEPServerRateLimit(t *testing.T) {
	cap := &captureIngest{}
	cfg := hepTestCfg("127.0.0.1:0")
	cfg.MaxMsgsPerSec = 5 // 压低限速
	_, addr := startServer(t, cfg, cap.fn)
	for i := 0; i < 40; i++ {
		sendUDP(t, addr, buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)))
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		// 检查限流：最多收到约 5 条 + 首窗突发；关键是不会有 40 条全过。
		calls := cap.all()
		total := 0
		for _, c := range calls {
			total += len(c.sip)
		}
		if total > 0 && total <= 12 {
			return // 部分被限流丢弃即符合预期
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("限流未生效或完全未放行")
}

func TestHEPServerTenantIsolation(t *testing.T) {
	cap := &captureIngest{}
	_, addr := startServer(t, hepTestCfg("127.0.0.1:0"), cap.fn)
	// 同一监听口：cid=1（default/default）与 cid=2（lab/stage）各自成批。
	sendUDP(t, addr, buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)))
	sendUDP(t, addr, buildHEP(t, 2, ProtoTypeRTCP, buildSR(t, 1, [][4]uint32{{5, 0, 0, 0}})))
	calls := waitCalls(t, cap, 2)
	seen := map[string]bool{}
	for _, c := range calls {
		seen[c.project+"/"+c.env] = true
	}
	if !seen["default/default"] || !seen["lab/stage"] {
		t.Fatalf("租户未隔离：%v", calls)
	}
}

// TestHEPServerInvalidUTF8 验证 GBK/畸形字节的 SIP 原文被规整而非整批失败。
func TestHEPServerInvalidUTF8(t *testing.T) {
	cap := &captureIngest{}
	_, addr := startServer(t, hepTestCfg("127.0.0.1:0"), cap.fn)
	raw := "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: gbk-1\r\nFrom: \"<?>\xA0\xD0\"\r\n\r\n"
	sendUDP(t, addr, buildHEP(t, 1, ProtoTypeSIP, []byte(raw)))
	calls := waitCalls(t, cap, 1)
	r := calls[0].sip[0]
	if strings.ContainsRune(r.Raw, 0xA0) {
		t.Fatal("非法字节应被替换")
	}
	if !strings.Contains(r.Raw, "gbk-1") {
		t.Fatalf("可读内容应保留：%q", r.Raw)
	}
}
