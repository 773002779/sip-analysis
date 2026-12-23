package store

import "testing"

// TestUpsertHopStreamsLastWriterWins 验证 M8 来源标记语义：
// 同来源累加、异来源整体替换（防 RTCP 累计值叠加虚增）。
func TestUpsertHopStreamsLastWriterWins(t *testing.T) {
	s := open(t)
	defer s.Close()
	// 同来源（agent）两次增量：累加 100+50=150。
	if err := s.UpsertHopStreams("p", "e", "kam", []HopStreamRow{
		{SrcIP: "1.1.1.1", DstIP: "2.2.2.2", SrcPort: 100, DstPort: 200, SSRC: 7, Packets: 100, Lost: 2, FirstTs: 10, LastTs: 20, Src: StreamSrcAgent},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertHopStreams("p", "e", "kam", []HopStreamRow{
		{SrcIP: "1.1.1.1", DstIP: "2.2.2.2", SrcPort: 100, DstPort: 200, SSRC: 7, Packets: 50, Lost: 1, FirstTs: 30, LastTs: 40, Src: StreamSrcAgent},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListHopStreams("p", "e", "kam")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if rows[0].Packets != 150 || rows[0].Lost != 3 || rows[0].FirstTs != 10 || rows[0].LastTs != 40 {
		t.Fatalf("同来源应累加：%+v", rows[0])
	}
	if rows[0].Src != StreamSrcAgent {
		t.Fatalf("来源标记=%q", rows[0].Src)
	}
	// 异来源（hep RTCP 累计值）：整体替换而不是叠加。
	if err := s.UpsertHopStreams("p", "e", "kam", []HopStreamRow{
		{SrcIP: "1.1.1.1", DstIP: "2.2.2.2", SrcPort: 100, DstPort: 200, SSRC: 7, Packets: 180, Lost: 4, FirstTs: 35, LastTs: 50, Src: StreamSrcHEP},
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.ListHopStreams("p", "e", "kam")
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
	if rows[0].Packets != 180 || rows[0].Lost != 4 || rows[0].FirstTs != 35 {
		t.Fatalf("异来源应整体替换：%+v", rows[0])
	}
	if rows[0].Src != StreamSrcHEP {
		t.Fatalf("来源应被覆盖为 hep：%q", rows[0].Src)
	}
	// 再回 agent（切回抓包）：又替换为 agent 的累计值。
	if err := s.UpsertHopStreams("p", "e", "kam", []HopStreamRow{
		{SrcIP: "1.1.1.1", DstIP: "2.2.2.2", SrcPort: 100, DstPort: 200, SSRC: 7, Packets: 60, FirstTs: 55, LastTs: 60},
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.ListHopStreams("p", "e", "kam")
	if rows[0].Packets != 60 || rows[0].Src != StreamSrcAgent {
		t.Fatalf("空 src 应按 agent 且替换：%+v", rows[0])
	}
}

// TestUpsertHopStreamsLegacyAccumulate：M8 之前的调用方（不填 Src）行为不变。
func TestUpsertHopStreamsLegacyAccumulate(t *testing.T) {
	s := open(t)
	defer s.Close()
	for i := 0; i < 2; i++ {
		if err := s.UpsertHopStreams("p", "e", "fs", []HopStreamRow{
			{SrcIP: "a", DstIP: "b", SrcPort: 1, DstPort: 2, SSRC: 1, Packets: 10},
		}); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := s.ListHopStreams("p", "e", "fs")
	if len(rows) != 1 || rows[0].Packets != 20 {
		t.Fatalf("旧行为（无 src 累加）被改变：%+v", rows)
	}
}
