package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"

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

func mustOpen(p string) *os.File {
	f, err := os.Open(p)
	if err != nil {
		panic(err)
	}
	return f
}
