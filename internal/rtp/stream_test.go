package rtp

import (
	"runtime"
	"testing"
	"time"
)

func mkHdr(seq uint16, ts uint32) *Header {
	return &Header{Version: 2, PayloadType: 8, Seq: seq, Timestamp: ts, SSRC: 1}
}

func TestTableBasics(t *testing.T) {
	tb := NewTable()
	base := time.Now()
	tb.Feed("10.0.0.1", "10.0.0.2", 16384, 20000, mkHdr(1, 1000), base)
	tb.Feed("10.0.0.1", "10.0.0.2", 16384, 20000, mkHdr(2, 1200), base.Add(20*time.Millisecond))
	tb.Feed("10.0.0.1", "10.0.0.2", 16384, 20000, mkHdr(4, 1400), base.Add(40*time.Millisecond)) // 缺 seq 3 → Lost=1
	ss := tb.Snapshot()
	if len(ss) != 1 {
		t.Fatalf("流数=%d", len(ss))
	}
	s := ss[0]
	if s.Packets != 3 {
		t.Errorf("Packets=%d", s.Packets)
	}
	if s.Lost != 1 {
		t.Errorf("Lost=%d 应为 1（seq 3 缺口）", s.Lost)
	}
	if s.SSRC != 1 {
		t.Errorf("SSRC=%d", s.SSRC)
	}
}

func TestTableTwoDirections(t *testing.T) {
	tb := NewTable()
	now := time.Now()
	tb.Feed("10.0.0.1", "10.0.0.2", 16384, 20000, mkHdr(1, 0), now)
	tb.Feed("10.0.0.2", "10.0.0.1", 20000, 16384, mkHdr(1, 0), now)
	if got := len(tb.Snapshot()); got != 2 {
		t.Errorf("双向应 2 条流，got=%d", got)
	}
}

func TestTableReorder(t *testing.T) {
	tb := NewTable()
	now := time.Now()
	tb.Feed("a", "b", 1, 2, mkHdr(10, 0), now)
	tb.Feed("a", "b", 1, 2, mkHdr(9, 0), now) // 乱序：seq 回退
	ss := tb.Snapshot()
	if ss[0].Reordered != 1 {
		t.Errorf("Reordered=%d 应为 1", ss[0].Reordered)
	}
	// 回退不新增 Lost（10 已收到，9 补上）
	if ss[0].Lost != 0 {
		t.Errorf("Lost=%d 应为 0", ss[0].Lost)
	}
}

func TestTableJitter(t *testing.T) {
	tb := NewTable()
	base := time.Now()
	// 到达间隔均匀 20ms → 抖动应很小；再故意抖一格 40ms → MaxJitter 增大
	for i := 0; i < 5; i++ {
		tb.Feed("a", "b", 1, 2, mkHdr(uint16(i), uint32(i)*160), base.Add(time.Duration(i)*20*time.Millisecond))
	}
	tb.Feed("a", "b", 1, 2, mkHdr(5, 800), base.Add(140*time.Millisecond)) // 预期 100ms，实际 140ms
	ss := tb.Snapshot()
	if ss[0].MaxJitterMs <= 0 {
		t.Errorf("MaxJitterMs=%v 应 >0", ss[0].MaxJitterMs)
	}
}

// TestTableJitterPerfectStream 钉住单位换算：8kHz 时间戳步进与到达间隔完全
// 一致时抖动必须为 0ms（旧实现把 tick 当 ms，20/30/40ms 会虚增到 140/210/280ms）。
func TestTableJitterPerfectStream(t *testing.T) {
	for _, ptimeMs := range []int{20, 30, 40} {
		tb := NewTable()
		base := time.Now()
		step := uint32(ptimeMs * 8) // 8kHz：1ms = 8 tick
		for i := 0; i < 10; i++ {
			tb.Feed("a", "b", 1, 2, mkHdr(uint16(i), uint32(i)*step),
				base.Add(time.Duration(i*ptimeMs)*time.Millisecond))
		}
		if got := tb.Snapshot()[0].MaxJitterMs; got != 0 {
			t.Errorf("完美 %dms/8kHz 流 MaxJitterMs=%v 应为 0", ptimeMs, got)
		}
	}
}

func TestTableDrainResets(t *testing.T) {
	tb := NewTable()
	base := time.Now()
	for i := 0; i < 3; i++ {
		tb.Feed("a", "b", 1, 2, mkHdr(uint16(i), uint32(i)*160), base.Add(time.Duration(i)*20*time.Millisecond))
	}
	first := tb.Drain()
	if len(first) != 1 || first[0].Packets != 3 {
		t.Fatalf("首次 Drain=%+v，应 1 条 3 包", first)
	}
	if got := tb.Drain(); len(got) != 0 {
		t.Fatalf("Drain 后应清空，got %+v", got)
	}
	// 清空后首包重新建立基线：上一窗口的末 seq/ts 不得参与丢包/抖动计算
	tb.Feed("a", "b", 1, 2, mkHdr(50, 99999), base.Add(time.Second))
	if ss := tb.Snapshot(); len(ss) != 1 || ss[0].Lost != 0 || ss[0].MaxJitterMs != 0 {
		t.Fatalf("Drain 后新流不应继承旧基线, got %+v", ss)
	}
}

// TestTableJitterPerturbed 钉住换算后的一次大迟到：预期 20ms、实际 1000ms，
// 平滑抖动应超过 50ms（R-MEDIA-02 阈值量级）。
func TestTableJitterPerturbed(t *testing.T) {
	tb := NewTable()
	base := time.Now()
	for i := 0; i < 5; i++ {
		tb.Feed("a", "b", 1, 2, mkHdr(uint16(i), uint32(i)*160),
			base.Add(time.Duration(i)*20*time.Millisecond))
	}
	tb.Feed("a", "b", 1, 2, mkHdr(5, 800), base.Add(1080*time.Millisecond))
	if got := tb.Snapshot()[0].MaxJitterMs; got <= 50 {
		t.Errorf("迟到包后 MaxJitterMs=%v 应 >50", got)
	}
}

// TestTableConcurrentFeedDrain 钉住 Feed/Drain 并发契约（agent 抓包 goroutine
// 与定时 Drain 并发）：不得 panic、不得出现负计数；全部喂入并最终 Drain 后，
// 累计 Packets 必须恰好等于喂入包数（每包只被一个窗口统计一次）。
func TestTableConcurrentFeedDrain(t *testing.T) {
	tb := NewTable()
	const fed = 500
	const drains = 200
	done := make(chan struct{})
	go func() {
		defer close(done)
		base := time.Now()
		for i := 0; i < fed; i++ {
			tb.Feed("10.0.0.1", "10.0.0.2", 16384, 20000,
				mkHdr(uint16(i), uint32(i)*160), base.Add(time.Duration(i)*20*time.Millisecond))
			runtime.Gosched() // 提高与 Drain 交错的概率：去掉互斥锁时更易暴露数据竞争
		}
	}()

	check := func(st StreamStats) {
		t.Helper()
		if st.Packets <= 0 || st.Lost < 0 || st.Reordered < 0 {
			t.Fatalf("并发 Drain 观测到非法计数：%+v", st)
		}
	}
	drained := 0
	for i := 0; i < drains; i++ {
		for _, st := range tb.Drain() {
			check(st)
			drained += st.Packets
		}
	}
	<-done
	for _, st := range tb.Drain() {
		check(st)
		drained += st.Packets
	}
	if drained != fed {
		t.Fatalf("累计 drained=%d，应等于 fed=%d（每包恰好统计一次）", drained, fed)
	}
}
