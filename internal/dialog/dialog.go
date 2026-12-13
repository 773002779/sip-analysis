package dialog

import (
	"strings"
	"sync"
	"time"

	"siptrace/internal/sip"
)

// Tracker 按 Call-ID(+From tag) 维护通话，Feed 返回受影响的 Call。
type Tracker struct {
	mu    sync.Mutex
	calls map[string]*Call // key: CallID
}

func NewTracker() *Tracker { return &Tracker{calls: make(map[string]*Call)} }

func (t *Tracker) get(callID string) *Call {
	c, ok := t.calls[callID]
	if !ok {
		c = &Call{CallID: callID, State: StateNull}
		t.calls[callID] = c
	}
	return c
}

// Feed 推入一条信令，更新状态机。无 INVITE 前导的孤响应返回 nil。
func (t *Tracker) Feed(m *sip.Message) *Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, existed := t.calls[m.CallID]
	if !existed {
		if !(m.IsRequest && m.Method == "INVITE") {
			return nil // 非新对话开局，忽略
		}
		c = t.get(m.CallID)
		c.StartedAt = time.Now()
		// 主被叫地址取自首 INVITE（后续消息同对话不变）
		if m.FromURI != "" {
			c.From = m.FromURI
		}
		if m.ToURI != "" {
			c.To = m.ToURI
		}
	}
	c.AddMsg(m)
	if m.CSeqMethod != "" {
		c.cseqMethod = m.CSeqMethod
	}
	if m.IsRequest {
		switch m.Method {
		case "INVITE":
			if c.State == StateNull || c.State == StateEnded {
				c.State = StateTrying
			}
		case "BYE", "CANCEL":
			c.State = StateEnded
			c.EndedAt = time.Now()
		}
	} else {
		code := statusCode(m.Status)
		switch {
		case code >= 100 && code < 200:
			if code == 180 && c.State == StateTrying { c.State = StateRinging }
		case code >= 200 && code < 300:
			if c.cseqMethod == "INVITE" && c.State != StateEnded { c.State = StateAnswered }
		case code >= 300:
			c.State = StateEnded
			c.HasProblem = true
			c.EndedAt = time.Now()
		}
	}
	return c
}

// CallByID 返回当前跟踪中的通话（不存在返回 nil）。
func (t *Tracker) CallByID(callID string) *Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls[callID]
}

func statusCode(s string) int {
	f := strings.Fields(s)
	if len(f) == 0 { return 0 }
	n := 0
	for _, ch := range f[0] {
		if ch < '0' || ch > '9' { return 0 }
		n = n*10 + int(ch-'0')
	}
	return n
}
