package rtp

import (
	"math"
	"strconv"
	"sync"
	"time"
)

// StreamStats 是一条单向流的累计统计。
type StreamStats struct {
	Hop              string // 采集点（agent_id）；单机/回放为空
	SrcIP, DstIP     string
	SrcPort, DstPort int
	SSRC             uint32
	Packets          int
	Lost             int // seq 缺口估计
	Reordered        int // seq 回退
	MaxJitterMs      float64
	AvgJitterMs      float64
	FirstTs, LastTs  int64 // 包到达时间 unix 毫秒
}

type streamKey struct {
	src, dst string // "ip:port->ip:port" 的两半
	ssrc     uint32
}

type streamState struct {
	stats     StreamStats
	lastSeq   uint16
	lastArr   time.Time
	lastRtpTs uint32
	jitter    float64 // RFC3550 到达间隔抖动（毫秒）
	jitterN   int
}

// Table 聚合同一观测点看到的全部 RTP 流。
type Table struct {
	mu      sync.Mutex
	streams map[streamKey]*streamState
}

func NewTable() *Table {
	return &Table{streams: make(map[streamKey]*streamState)}
}

func (t *Table) Feed(srcIP, dstIP string, srcPort, dstPort int, h *Header, ts time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := streamKey{src: ep(srcIP, srcPort), dst: ep(dstIP, dstPort), ssrc: h.SSRC}
	s, ok := t.streams[k]
	if !ok {
		s = &streamState{stats: StreamStats{
			SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort, SSRC: h.SSRC,
			FirstTs: ts.UnixMilli(),
		}}
		t.streams[k] = s
	}
	s.stats.Packets++
	s.stats.LastTs = ts.UnixMilli()
	// 丢包/乱序：首包不计
	if s.stats.Packets > 1 {
		diff := int16(h.Seq - s.lastSeq) // 环形回绕安全
		switch {
		case diff == 1: // 正常推进
		case diff > 1:
			s.stats.Lost += int(diff) - 1
		case diff < 0:
			s.stats.Reordered++
			if diff <= -30000 { // 回绕，实际推进
				s.stats.Lost += 65536 + int(diff) - 1
				s.stats.Reordered--
			}
		}
	}
	// RFC3550 抖动：D(i) = (到达间隔 ms) - (RTP 时间戳间隔换算 ms)。
	// M2 假定 8kHz 时钟（PCMA/PCMU：1 tick = 0.125ms，故 tick/8 = ms）；
	// 时钟频率后续应由 codec/PT 推导，不能对所有编码都按 8kHz 处理。
	if s.stats.Packets > 1 {
		arrivalDelta := ts.Sub(s.lastArr).Milliseconds()
		rtpDelta := int32(h.Timestamp - s.lastRtpTs)
		d := float64(arrivalDelta) - float64(rtpDelta)/8
		s.jitter = s.jitter + (math.Abs(d)-s.jitter)/16
		s.jitterN++
		if s.jitter > s.stats.MaxJitterMs {
			s.stats.MaxJitterMs = s.jitter
		}
		if s.jitterN > 0 {
			s.stats.AvgJitterMs = s.jitter // 递推式即平滑均值
		}
	}
	s.lastSeq = h.Seq
	s.lastArr = ts
	s.lastRtpTs = h.Timestamp
}

func (t *Table) Snapshot() []StreamStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]StreamStats, 0, len(t.streams))
	for _, s := range t.streams {
		out = append(out, s.stats)
	}
	return out
}

// Drain 返回当前流统计并清空流表：agent 每 5s 增量上报用。
// 清空即丢弃 seq/时间戳基线——下一窗口首包重新建立基线，不跨窗口计算丢包/抖动。
// 取快照与清空在同一把锁内完成，避免与并发 Feed 之间丢窗口。
func (t *Table) Drain() []StreamStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]StreamStats, 0, len(t.streams))
	for _, s := range t.streams {
		out = append(out, s.stats)
	}
	t.streams = make(map[streamKey]*streamState)
	return out
}

func ep(ip string, port int) string { return ip + ":" + strconv.Itoa(port) }
