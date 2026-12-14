package pipeline

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/capture"
	"siptrace/internal/dialog"
	"siptrace/internal/store"
	"siptrace/internal/testutil"
)

const invite = "INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
	"From: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\n" +
	"Call-ID: e2e-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

const ok200 = "SIP/2.0 200 OK\r\n" +
	"From: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\n" +
	"Call-ID: e2e-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

const bye = "BYE sip:200@10.0.0.2 SIP/2.0\r\n" +
	"From: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\n" +
	"Call-ID: e2e-1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"

func TestPipelineEndToEnd(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "in.pcap")
	pkts := []testutil.UDPPacket{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(invite)},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060, Payload: []byte(ok200)},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(bye)},
	}
	if err := testutil.WriteSIPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tr := dialog.NewTracker()

	f := mustOpen(pcapPath)
	defer f.Close()
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if err := Run(context.Background(), h, st, tr, nil); err != nil {
		t.Fatal(err)
	}

	calls, err := st.ListCalls(store.CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("calls=%d", len(calls))
	}
	if calls[0].CallID != "e2e-1" {
		t.Errorf("CallID=%q", calls[0].CallID)
	}
	if calls[0].From != "sip:100@10.0.0.1" {
		t.Errorf("From=%q", calls[0].From)
	}
	if calls[0].To != "sip:200@10.0.0.2" {
		t.Errorf("To=%q", calls[0].To)
	}
	_, msgs, err := st.CallDetail("e2e-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 3 {
		t.Fatalf("msgs=%d 应为 3", len(msgs))
	}
}

const inviteWithSdp = "INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
	"From: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\n" +
	"Call-ID: e2e-2\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n" +
	"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n" +
	"m=audio 16384 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"

const ok200WithSdp = "SIP/2.0 200 OK\r\n" +
	"From: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\n" +
	"Call-ID: e2e-2\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n" +
	"v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\n" +
	"m=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"

func mkRTP(seq uint16) []byte {
	hdr := []byte{0x80, 0x08, byte(seq >> 8), byte(seq), 0, 0, 0, 0, 0, 0, 0, 1}
	return append(hdr, make([]byte, 160)...)
}

func TestPipelineMediaEndToEnd(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "in.pcap")
	pkts := []testutil.UDPPacket{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(inviteWithSdp)},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060, Payload: []byte(ok200WithSdp)},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: mkRTP(1)},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: mkRTP(3)}, // seq 缺口 → Lost=1
	}
	if err := testutil.WriteSIPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	f := mustOpen(pcapPath)
	defer f.Close()
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if err := Run(context.Background(), h, st, dialog.NewTracker(), nil); err != nil {
		t.Fatal(err)
	}

	_, msgs, legs, streams, findings, err := st.CallFull("e2e-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("msgs=%d", len(msgs))
	}
	if len(legs) != 1 || legs[0].Codec != "PCMA/8000" {
		t.Fatalf("legs=%+v 应有 PCMA/8000 腿", legs)
	}
	if len(streams) == 0 || streams[0].Lost != 1 {
		t.Fatalf("streams=%+v 应 Lost=1（seq 2 缺口）", streams)
	}
	// Task 12 期望演进：真实规则引擎下该 pcap（仅正向 2 包 RTP）触发
	// R-MEDIA-03 单向语音（严重）；R-MEDIA-01 不触发（Packets=2 < 50 门槛）。
	if len(findings) != 1 || findings[0].RuleID != "R-MEDIA-03" {
		t.Fatalf("findings=%+v 真实引擎下应恰为 R-MEDIA-03", findings)
	}
	if findings[0].Severity != "严重" {
		t.Errorf("R-MEDIA-03 Severity=%q 应为 严重", findings[0].Severity)
	}
}

// TestPipelineRetransmittedInviteSdp 回归 F1：200 前到达的重传 INVITE+SDP
// 不得被媒体注册表当成 answer（否则腿自指、流全部失配、假 R-MEDIA-04）。
// 期望：腿端点为两个不同协商端点，正反两向流均归属到通话，无 R-MEDIA-04
//（R-SIG-03 重传提示可同时出现）。
func TestPipelineRetransmittedInviteSdp(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "in.pcap")
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	pkts := []testutil.UDPPacket{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(inviteWithSdp), Ts: base},
		// 重传的 INVITE+SDP（200 之前到达）——首个请求 SDP 已被注册，此条必须忽略。
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(inviteWithSdp), Ts: base.Add(500 * time.Millisecond)},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060, Payload: []byte(ok200WithSdp), Ts: base.Add(time.Second)},
		// 正向：caller 媒体端点 → callee 媒体端点
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: mkRTP(1), Ts: base.Add(1100 * time.Millisecond)},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: mkRTP(2), Ts: base.Add(1120 * time.Millisecond)},
		// 反向：callee 媒体端点 → caller 媒体端点
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, Payload: mkRTP(1), Ts: base.Add(1100 * time.Millisecond)},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, Payload: mkRTP(2), Ts: base.Add(1120 * time.Millisecond)},
	}
	if err := testutil.WriteSIPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	f := mustOpen(pcapPath)
	defer f.Close()
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if err := Run(context.Background(), h, st, dialog.NewTracker(), nil); err != nil {
		t.Fatal(err)
	}

	_, _, legs, streams, findings, err := st.CallFull("e2e-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(legs) != 2 {
		t.Fatalf("legs=%+v 应含正反两向共 2 条腿行", legs)
	}
	// 腿端点必须来自两个不同的协商端点，绝不出现自指（LocalEP==RemoteEP）。
	want := map[string]bool{
		"10.0.0.1:16384->10.0.0.2:20000": true,
		"10.0.0.2:20000->10.0.0.1:16384": true,
	}
	for _, l := range legs {
		if l.LocalEP == l.RemoteEP {
			t.Fatalf("腿自指：%q == %q", l.LocalEP, l.RemoteEP)
		}
		if !want[l.LocalEP+"->"+l.RemoteEP] {
			t.Fatalf("腿端点=(%q,%q) 不在两个协商端点之间", l.LocalEP, l.RemoteEP)
		}
	}
	if len(streams) != 2 {
		t.Fatalf("streams=%+v 应含正反两向共 2 条", streams)
	}
	for _, s := range streams {
		if s.Packets <= 0 {
			t.Errorf("流 %s->%s Packets=%d 应 >0", s.SrcIP, s.DstIP, s.Packets)
		}
	}
	for _, f := range findings {
		if f.RuleID == "R-MEDIA-04" {
			t.Fatalf("findings=%+v 不应命中断言无媒体的 R-MEDIA-04（媒体已建立）", findings)
		}
	}
}

// TestPipelineNatRewrittenRtp 回归 F2：NAT 改写的 RTP 源地址（10.9.9.9）
// 发往协商的 answer 端点（10.0.0.2:20000）时，应由 media.Match 的接收端
// 回退归属到通话（不再落 CallID=""），从而 R-NAT-02 端到端可达，且因
// 媒体存在不再误报 R-MEDIA-04。
func TestPipelineNatRewrittenRtp(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "in.pcap")
	base := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	pkts := []testutil.UDPPacket{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(inviteWithSdp), Ts: base},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060, Payload: []byte(ok200WithSdp), Ts: base.Add(50 * time.Millisecond)},
		// 正常正向/反向各一包
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Payload: mkRTP(1), Ts: base.Add(100 * time.Millisecond)},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, Payload: mkRTP(1), Ts: base.Add(100 * time.Millisecond)},
		// NAT 改写源地址：发往 answer 端点，源 IP 不在 SDP 声明集内。
		{SrcIP: "10.9.9.9", DstIP: "10.0.0.2", SrcPort: 5000, DstPort: 20000, Payload: mkRTP(1), Ts: base.Add(120 * time.Millisecond)},
	}
	if err := testutil.WriteSIPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	f := mustOpen(pcapPath)
	defer f.Close()
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if err := Run(context.Background(), h, st, dialog.NewTracker(), nil); err != nil {
		t.Fatal(err)
	}

	_, _, _, streams, findings, err := st.CallFull("e2e-2")
	if err != nil {
		t.Fatal(err)
	}
	// (a) NAT 流应归属到本通话（通过 CallFull 查询到即证明 call_id 非空）。
	var nat *store.StreamRow
	for i := range streams {
		if streams[i].SrcIP == "10.9.9.9" {
			nat = &streams[i]
		}
	}
	if nat == nil {
		t.Fatalf("streams=%+v 缺 NAT 改写流（应归属到通话而非 CallID=\"\"）", streams)
	}
	if nat.CallID != "e2e-2" {
		t.Errorf("NAT 流 CallID=%q 应为 e2e-2", nat.CallID)
	}
	// (b) R-NAT-02（重要）应命中；(c) 不应假报 R-MEDIA-04。
	var nat02, media04 bool
	for _, f := range findings {
		switch f.RuleID {
		case "R-NAT-02":
			nat02 = true
			if f.Severity != "重要" {
				t.Errorf("R-NAT-02 Severity=%q 应为 重要", f.Severity)
			}
		case "R-MEDIA-04":
			media04 = true
		}
	}
	if !nat02 {
		t.Fatalf("findings=%+v 缺 R-NAT-02（NAT 改写源地址）", findings)
	}
	if media04 {
		t.Fatalf("findings=%+v 不应命中断言无媒体的 R-MEDIA-04", findings)
	}
}

// 第二路通话（R-SIG-02 用）：无 SDP 的 INVITE + 404，Call-ID 与媒体路分开。
const invite404 = "INVITE sip:300@10.0.0.2 SIP/2.0\r\n" +
	"From: <sip:100@10.0.0.1>;tag=c\r\nTo: <sip:300@10.0.0.2>\r\n" +
	"Call-ID: e2e-3\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

const notFound404 = "SIP/2.0 404 Not Found\r\n" +
	"From: <sip:100@10.0.0.1>;tag=c\r\nTo: <sip:300@10.0.0.2>;tag=d\r\n" +
	"Call-ID: e2e-3\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"

func TestPipelineDiagnosisEndToEnd(t *testing.T) {
	// 通话一（e2e-2，复用 Task 7 媒体常量）：INVITE+SDP / 200+SDP +
	// 60 包奇数序号 RTP（1,3,…,119 → 59 个单包缺口）：丢包 59/60≈98% > 15%
	// → R-MEDIA-01（严重）；仅正向有流 → R-MEDIA-03（严重）。
	// 通话二（e2e-3）：INVITE + 404 → R-SIG-02（重要）。
	pcapPath := filepath.Join(t.TempDir(), "in.pcap")
	base := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	pkts := []testutil.UDPPacket{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060, Payload: []byte(inviteWithSdp), Ts: base},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060, Payload: []byte(ok200WithSdp), Ts: base.Add(10 * time.Millisecond)},
	}
	for i := 0; i < 60; i++ { // 奇数序号：1,3,…,119 → Lost=59, Packets=60
		pkts = append(pkts, testutil.UDPPacket{
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000,
			Payload: mkRTP(uint16(1 + 2*i)), Ts: base.Add(time.Duration(20+i) * 10 * time.Millisecond),
		})
	}
	pkts = append(pkts,
		testutil.UDPPacket{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060,
			Payload: []byte(invite404), Ts: base.Add(time.Duration(85) * 10 * time.Millisecond)},
		testutil.UDPPacket{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 5060, DstPort: 5060,
			Payload: []byte(notFound404), Ts: base.Add(time.Duration(86) * 10 * time.Millisecond)},
	)
	if err := testutil.WriteSIPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	f := mustOpen(pcapPath)
	defer f.Close()
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}

	if err := Run(context.Background(), h, st, dialog.NewTracker(), nil); err != nil {
		t.Fatal(err)
	}

	// 通话一：媒体统计落库正确，R-MEDIA-01 严重命中且证据非空。
	_, _, _, streams, findings, err := st.CallFull("e2e-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(streams) != 1 || streams[0].Packets != 60 || streams[0].Lost != 59 {
		t.Fatalf("streams=%+v 应 Packets=60 Lost=59（奇数序号缺口）", streams)
	}
	if len(findings) < 1 {
		t.Fatalf("findings 为空，真实引擎应命中 R-MEDIA-01/R-MEDIA-03")
	}
	var m01, m03 *store.FindingRow
	for i := range findings {
		switch findings[i].RuleID {
		case "R-MEDIA-01":
			m01 = &findings[i]
		case "R-MEDIA-03":
			m03 = &findings[i]
		}
	}
	if m01 == nil {
		t.Fatalf("findings=%+v 缺 R-MEDIA-01（丢包 98%% > 15%%）", findings)
	}
	if m01.Severity != "严重" {
		t.Errorf("R-MEDIA-01 Severity=%q 应为 严重（>15%%）", m01.Severity)
	}
	if m01.EvidenceJSON == "" {
		t.Errorf("R-MEDIA-01 EvidenceJSON 为空")
	}
	if m03 == nil {
		t.Fatalf("findings=%+v 缺 R-MEDIA-03（仅正向有流）", findings)
	}
	if m03.EvidenceJSON == "" {
		t.Errorf("R-MEDIA-03 EvidenceJSON 为空")
	}

	// 通话二：R-SIG-02 拒绝命中。
	_, _, _, _, findings2, err := st.CallFull("e2e-3")
	if err != nil {
		t.Fatal(err)
	}
	found404 := false
	for _, f := range findings2 {
		if f.RuleID == "R-SIG-02" {
			found404 = true
			if f.Severity != "重要" {
				t.Errorf("R-SIG-02 Severity=%q 应为 重要", f.Severity)
			}
			if f.EvidenceJSON == "" {
				t.Errorf("R-SIG-02 EvidenceJSON 为空")
			}
		}
	}
	if !found404 {
		t.Fatalf("findings=%+v 缺 R-SIG-02（404 拒绝）", findings2)
	}

	// 两路通话的 diag_summary 均已回写非空。
	for _, callID := range []string{"e2e-2", "e2e-3"} {
		sum, err := st.DiagSummary(callID)
		if err != nil {
			t.Fatal(err)
		}
		if sum == "" {
			t.Errorf("call %s diag_summary 为空", callID)
		}
		t.Logf("%s diag_summary=%q", callID, sum)
	}
}


// errSource 模拟损坏/截断的包源：ReadPacketData 恒返回非 EOF 错误。
type errSource struct{}

func (errSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return nil, gopacket.CaptureInfo{}, errors.New("boom")
}

func TestRunPropagatesReadError(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	err = Run(context.Background(), errSource{}, st, dialog.NewTracker(), nil)
	if err == nil || err.Error() != "boom" {
		t.Fatalf("err=%v 应为 boom", err)
	}
}

// sipFrame 把一条 SIP 消息编成 Ethernet/IPv4/UDP 帧（fake 包源用，跨平台）。
func sipFrame(payload string) []byte {
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("10.0.0.1").To4(), DstIP: net.ParseIP("10.0.0.2").To4(),
	}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte(payload))); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// timeoutSource 模拟 live 抓包超时窗口：先按序返回给定帧，耗尽后恒返回
// capture.ErrReadTimeout；首次读超时时触发 onTimeout（用于"超时已出现后取消"）。
type timeoutSource struct {
	frames    [][]byte
	n         int
	onTimeout func()
	once      sync.Once
}

func (s *timeoutSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.n < len(s.frames) {
		f := s.frames[s.n]
		s.n++
		return f, gopacket.CaptureInfo{
			Timestamp:     time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC),
			CaptureLength: len(f), Length: len(f),
		}, nil
	}
	if s.onTimeout != nil {
		s.once.Do(s.onTimeout)
	}
	s.n++
	return nil, gopacket.CaptureInfo{}, capture.ErrReadTimeout
}

// runWithin 在 2s 内等待 RunWith 返回，防止读超时被误当致命错误/死循环时挂住测试。
func runWithin(t *testing.T, ctx context.Context, src gopacket.PacketDataSource, deps Deps) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- RunWith(ctx, src, deps) }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("RunWith 未在 2s 内返回（读超时未被当作非致命唤醒）")
		return nil
	}
}

// TestRunWithReadTimeoutCancellation 证明读超时是非致命唤醒、且取消检查点会
// flush+finalize 后干净返回：live 停机不再依赖并发 pcap_close 唤醒阻塞读。
func TestRunWithReadTimeoutCancellation(t *testing.T) {
	openStore := func(t *testing.T) *store.Store {
		st, err := store.Open(filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	}

	t.Run("预取消上下文立即返回", func(t *testing.T) {
		st := openStore(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // 进入循环前已取消：首个检查点即 flush+finalize 返回
		if err := runWithin(t, ctx, &timeoutSource{}, DefaultDeps(st, dialog.NewTracker(), nil)); err != nil {
			t.Fatalf("err=%v 应为 nil", err)
		}
	})

	t.Run("读超时后取消并落库待收尾通话", func(t *testing.T) {
		st := openStore(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		src := &timeoutSource{frames: [][]byte{sipFrame(invite)}, onTimeout: cancel}
		if err := runWithin(t, ctx, src, DefaultDeps(st, dialog.NewTracker(), nil)); err != nil {
			t.Fatalf("err=%v 应为 nil（读超时非致命）", err)
		}
		calls, err := st.ListCalls(store.CallFilter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 || calls[0].CallID != "e2e-1" {
			t.Fatalf("calls=%+v 收尾应落库待收尾通话", calls)
		}
		_, msgs, err := st.CallDetail("e2e-1")
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 1 {
			t.Fatalf("msgs=%d 应为 1（flush 应落待入库消息）", len(msgs))
		}
	})
}

func mustOpen(p string) *os.File {
	f, err := os.Open(p)
	if err != nil {
		panic(err)
	}
	return f
}
