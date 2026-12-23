package web

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/store"
)

// evidenceServer 起一个带证据路由的管理接口：evidence 目录指向临时目录。
func evidenceServer(t *testing.T) (*httptest.Server, *store.Store, *server.EvidenceManager, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ev.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := auth.NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	evDir := filepath.Join(t.TempDir(), "evidence")
	mgr := server.NewEvidenceManager(config.EvidenceConfig{
		Dir: evDir, RingBytes: 1 << 20, IngestRateLimitByteSec: 32 << 20, MaxOpenRings: 16,
	})
	srv := httptest.NewServer(New(st, Options{Admin: svc, Evidence: &EvidenceSource{Manager: mgr}}))
	t.Cleanup(srv.Close)
	return srv, st, mgr, pw
}

// writeTestShard 手工写一个含 4 个 UDP 包的分片 pcap（窗外/命中/干扰/窗外）。
func writeTestShard(t *testing.T, path string, base time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, 1); err != nil {
		t.Fatal(err)
	}
	mk := func(srcIP, dstIP string) []byte {
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true}
		eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)}
		udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
		_ = udp.SetNetworkLayerForChecksum(ip)
		_ = gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte("INVITE sip:x SIP/2.0\r\n\r\n")))
		return buf.Bytes()
	}
	pkts := []struct {
		ts   time.Time
		data []byte
	}{
		{base.Add(-60 * time.Second), mk("172.20.0.101", "172.20.0.10")}, // 时间窗外（早）
		{base, mk("172.20.0.101", "172.20.0.10")},                       // 命中（端点 + 窗内）
		{base.Add(5 * time.Second), mk("10.9.9.9", "10.8.8.8")},         // 窗内但端点不命中
		{base.Add(120 * time.Second), mk("172.20.0.101", "172.20.0.10")}, // 窗外（晚）
	}
	for _, p := range pkts {
		ci := gopacket.CaptureInfo{Timestamp: p.ts, CaptureLength: len(p.data), Length: len(p.data)}
		if err := w.WritePacket(ci, p.data); err != nil {
			t.Fatal(err)
		}
	}
}

// respWrap 包一层响应，便于读头部与正文。
type respWrap struct{ r *http.Response }

func (w *respWrap) Header() http.Header  { return w.r.Header }
func (w *respWrap) RawBytes(t *testing.T) []byte {
	t.Helper()
	defer w.r.Body.Close()
	b := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for {
		n, err := w.r.Body.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	return b
}

func (w *respWrap) StatusCode() int { return w.r.StatusCode }

// doGet 带 cookie 的 GET 请求。
func doGet(t *testing.T, srv *httptest.Server, path, token string) *respWrap {
	t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+path, nil)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: token})
	}
	r, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return &respWrap{r}
}

func TestEvidenceListAndDownload(t *testing.T) {
	srv, _, mgr, pw := evidenceServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "ev-pass-123"}, true); resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d %v", resp.StatusCode, out)
	}
	super = loginAdmin(t, srv, "admin", "ev-pass-123")
	base := time.Unix(1700000000, 0)
	writeTestShard(t, filepath.Join(mgr.Shards("p", "e", "kam1")[0]), base)
	mgr.Close() // Windows：先关句柄再被 HTTP handler 读取

	// 枚举。
	_, out := doJSON(t, srv, "GET", "/api/admin/evidence?project=p&env=e", super, nil, false)
	agents, _ := out["agents"].([]any)
	if len(agents) != 1 {
		t.Fatalf("应枚举到 1 个 agent：%v", out)
	}
	// 下载。
	if resp := doGet(t, srv, "/api/admin/evidence/file?project=p&env=e&agent=kam1&shard=0", super); resp.StatusCode() != 200 {
		t.Fatalf("下载应 200：%d", resp.StatusCode())
	}
	// 坏 shard。
	if resp := doGet(t, srv, "/api/admin/evidence/file?project=p&env=e&agent=kam1&shard=9", super); resp.StatusCode() != 400 {
		t.Fatalf("shard=9 应 400：%d", resp.StatusCode())
	}
	// 目录穿越。
	if resp := doGet(t, srv, "/api/admin/evidence/file?project=p&env=e&agent=..%2F..%2Fetc&shard=0", super); resp.StatusCode() == 200 {
		t.Fatal("穿越 agent 名应被拒绝")
	}
	// 不存在的分片。
	if resp := doGet(t, srv, "/api/admin/evidence/file?project=p&env=e&agent=nobody&shard=0", super); resp.StatusCode() != 404 {
		t.Fatalf("不存在分片应 404：%d", resp.StatusCode())
	}
	// 未登录。
	if resp := doGet(t, srv, "/api/admin/evidence?project=p&env=e", ""); resp.StatusCode() != 401 {
		t.Fatalf("未登录应 401：%d", resp.StatusCode())
	}
}

// TestEvidenceCallExport：单通话导出只包含时间窗 + 端点命中的包。
func TestEvidenceCallExport(t *testing.T) {
	srv, st, mgr, pw := evidenceServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "ev-pass-123"}, true); resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d %v", resp.StatusCode, out)
	}
	super = loginAdmin(t, srv, "admin", "ev-pass-123")
	base := time.Unix(1700000000, 0)
	baseMs := base.UnixMilli()
	// 通话：INVITE@base、BYE@base+3s；媒体流端点 172.20.0.30/172.21.0.3。
	if err := st.UpsertCall(store.CallRow{Project: "p", Env: "e", CallID: "call-1",
		From: "a", To: "b", State: "ended", StartedAt: baseMs, EndedAt: baseMs + 3000}); err != nil {
		t.Fatal(err)
	}
	msgs := []store.MsgRow{
		{CallID: "call-1", Project: "p", Env: "e", Ts: baseMs, Method: "INVITE", IsRequest: true, SrcIP: "172.20.0.101", DstIP: "172.20.0.10", Raw: "INVITE sip:x SIP/2.0\r\n\r\n"},
		{CallID: "call-1", Project: "p", Env: "e", Ts: baseMs + 3000, Method: "BYE", IsRequest: true, SrcIP: "172.20.0.101", DstIP: "172.20.0.10", Raw: "BYE sip:x SIP/2.0\r\n\r\n"},
	}
	if err := st.SaveMsgsHop("kam1", msgs); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveStreams("call-1", []store.StreamRow{{
		CallID: "call-1", Hop: "rtp1", SrcIP: "172.20.0.30", DstIP: "172.21.0.3",
		SrcPort: 30000, DstPort: 40000, SSRC: 7, Packets: 100, FirstTs: baseMs + 100, LastTs: baseMs + 2900,
	}}); err != nil {
		t.Fatal(err)
	}
	// 分片：命中通话端点的包 + 干扰包。
	writeTestShard(t, filepath.Join(mgr.Shards("p", "e", "kam1")[0]), base)
	mgr.Close()

	resp := doGet(t, srv, "/api/admin/evidence/call?call_id=call-1", super)
	if resp.StatusCode() != 200 {
		t.Fatalf("导出应 200：%d", resp.StatusCode())
	}
	if resp.Header().Get("X-Siptrace-Matched") == "" {
		t.Fatal("应带 X-Siptrace-Matched 头")
	}
	body := resp.RawBytes(t)
	n := countExportedPackets(t, body)
	if n != 1 {
		t.Fatalf("时间窗+端点过滤后应命中 1 包（base 时刻 172.20.0.101→.10），got %d", n)
	}
	// 不存在的通话。
	resp = doGet(t, srv, "/api/admin/evidence/call?call_id=none", super)
	if resp.StatusCode() != 404 {
		t.Fatalf("未知通话应 404：%d", resp.StatusCode())
	}
}

// countExportedPackets 逐 pcap 包头推进计数（pcapgo 写出 = 主机序；这里同时
// 识别大/小端 magic）。
func countExportedPackets(t *testing.T, data []byte) int {
	t.Helper()
	if len(data) < 24 {
		return 0
	}
	be := binary.LittleEndian.Uint32(data[0:4]) != 0xa1b2c3d4
	off := 24
	n := 0
	for off+16 <= len(data) {
		var incl uint32
		if be {
			incl = binary.BigEndian.Uint32(data[off+8 : off+12])
		} else {
			incl = binary.LittleEndian.Uint32(data[off+8 : off+12])
		}
		if int(incl) > len(data)-off-16 {
			break
		}
		off += 16 + int(incl)
		n++
	}
	return n
}

// TestEvidenceDisabled：未注入 Evidence 时路由返回 501（向后兼容旧部署）。
func TestEvidenceDisabled(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "none.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc, err := auth.NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, Options{Admin: svc})) // 无 Evidence
	defer srv.Close()
	super := loginAdmin(t, srv, "admin", pw)
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "ev-pass-123"}, true); resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d %v", resp.StatusCode, out)
	}
	super = loginAdmin(t, srv, "admin", "ev-pass-123")
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/evidence", super, nil, false); resp.StatusCode != 501 {
		t.Fatalf("evidence 未启用应 501：%d", resp.StatusCode)
	}
}
