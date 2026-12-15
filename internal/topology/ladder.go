package topology

import (
	"sort"

	"siptrace/internal/store"
)

// LadderEvent 是信令阶梯上的一支箭头：发送组件 → 接收组件。
//
// 数据来源只用“srcIP 对应的组件 != 观测 hop”的捕获记录：发送方自己的
// 采集点会跳过，下一跳的采集点把同一条报文补成一条边，因此不需要跨 hop
// 匹配原文，也不会把代理的入/出两份拷贝算成两次发送。
type LadderEvent struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Label   string `json:"label"`
	Request bool   `json:"request"`
	Ts      int64  `json:"ts"`
	RelMs   int64  `json:"relMs"`
	Hop     string `json:"hop"`
	CallID  string `json:"callId"`
	Problem bool   `json:"problem"`
	Index   int    `json:"index"` // 在 msgs 切片中的下标（对应原文/表格行）
}

// Ladder 是通话的信令阶梯：列 = 参与组件（按首次出现时间左侧到右侧），
// 事件按时间升序。
type Ladder struct {
	Columns    []string      `json:"columns"`
	Events     []LadderEvent `json:"events"`
	DurationMs int64         `json:"durationMs"`
}

// BuildLadder 从信令观测生成阶梯。空输入返回空列/空事件（非 nil）。
func BuildLadder(inv *Inventory, msgs []store.MsgRow, findings []FindingRef) Ladder {
	l := Ladder{Columns: []string{}, Events: []LadderEvent{}}
	cols := map[string]int64{}
	problemHop := map[string]bool{}
	for _, f := range findings {
		if f.Problem && f.Hop != "" {
			problemHop[inv.NodeName(f.Hop)] = true
			problemHop[inv.NodeName(f.PeerHop)] = true
		}
	}
	var minTs int64
	for i, m := range msgs {
		from := inv.NodeID(m.SrcIP)
		to := inv.NodeName(m.Hop)
		if from == "" || to == "" || from == to {
			continue
		}
		label := m.Method
		if label == "" {
			label = m.Status
		}
		if m.Ts > 0 && (minTs == 0 || m.Ts < minTs) {
			minTs = m.Ts
		}
		l.Events = append(l.Events, LadderEvent{
			From: from, To: to, Label: label, Request: m.IsRequest,
			Ts: m.Ts, Hop: m.Hop, CallID: m.CallID,
			Problem: problemHop[to], Index: i,
		})
		for _, n := range []string{from, to} {
			if _, ok := cols[n]; !ok {
				cols[n] = m.Ts
			} else if m.Ts > 0 && (cols[n] == 0 || m.Ts < cols[n]) {
				cols[n] = m.Ts
			}
		}
	}
	if len(l.Events) == 0 {
		return l
	}
	// 时间升序；相同时间戳保持输入顺序（msgs 已按 (ts,id) 排序）。
	sort.SliceStable(l.Events, func(i, j int) bool { return l.Events[i].Ts < l.Events[j].Ts })
	for i := range l.Events {
		if minTs > 0 && l.Events[i].Ts >= minTs {
			l.Events[i].RelMs = l.Events[i].Ts - minTs
		}
	}
	names := make([]string, 0, len(cols))
	for n := range cols {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		fi, fj := cols[names[i]], cols[names[j]]
		if fi != fj {
			if fi == 0 {
				return false
			}
			if fj == 0 {
				return true
			}
			return fi < fj
		}
		return names[i] < names[j]
	})
	l.Columns = names
	last := l.Events[len(l.Events)-1].Ts
	if minTs > 0 && last > minTs {
		l.DurationMs = last - minTs
	}
	return l
}
