package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
	if len(findings) != 0 {
		t.Fatalf("NullEngine 下 findings 应为空，got %d", len(findings))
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
