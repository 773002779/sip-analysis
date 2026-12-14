package ingestpb

import (
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestBatchRoundTrip(t *testing.T) {
	in := &Batch{
		AgentId: "agent-a", Host: "kam1", SentAtMs: 1797156000000,
		Sip:     []*SipRecord{{CallId: "c1", TsMs: 1797156000001, Method: "INVITE", IsRequest: true, SrcIp: "10.0.0.1", Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}},
		Streams: []*StreamDelta{{SrcIp: "10.0.0.1", DstIp: "10.0.0.2", SrcPort: 16384, DstPort: 20000, Ssrc: 7, Packets: 50, Lost: 1, MaxJitterMs: 3.5, AvgJitterMs: 1.25, FirstTsMs: 1, LastTsMs: 2}},
	}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Batch
	if err := proto.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.AgentId != "agent-a" || len(out.Sip) != 1 || out.Sip[0].Raw != in.Sip[0].Raw {
		t.Fatalf("roundtrip=%+v", &out)
	}
	if out.Streams[0].Ssrc != 7 || out.Streams[0].MaxJitterMs != 3.5 {
		t.Fatalf("stream roundtrip=%+v", out.Streams[0])
	}
}
