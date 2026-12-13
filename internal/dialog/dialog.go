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

// Feed 推入一条信令（用当前时间；测试或离线回放请用 FeedAt）。
func (t *Tracker) Feed(m *sip.Message) *Call {
	return t.FeedAt(m, time.Now())
}

// FeedAt 推入一条信令并指定包时间戳（回放/采集场景用抓包时间，避免时钟域分裂）。
func (t *Tracker) FeedAt(m *sip.Message, pktTs time.Time) *Call {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, existed := t.calls[m.CallID]
	if !existed {
		if !(m.IsRequest && m.Method == "INVITE") {
			return nil // 非新对话开局，忽略
		}
		c = t.get(m.CallID)
		c.StartedAt = pktTs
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
			c.EndedAt = pktTs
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
			c.EndedAt = pktTs
			if !isExpectedSipCode(code) {
				c.HasProblem = true
			}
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

// isExpectedSipCode 判断该响应码是否属于正常信令流程（鉴权挑战、正常取消），
// 这些码不应把通话标记为问题。
func isExpectedSipCode(code int) bool {
	switch code {
	case 401, 407, 487: // 鉴权挑战与正常取消
		return true
	}
	return false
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
