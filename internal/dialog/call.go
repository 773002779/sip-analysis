package dialog

import (
	"time"

	"siptrace/internal/sip"
)

// Call 聚合一路通话的信令侧。
type Call struct {
	CallID     string
	From, To   string
	State      State
	StartedAt  time.Time
	EndedAt    time.Time
	Msgs       []*sip.Message
	HasProblem bool

	cseqMethod string // 最近一条带 CSeq 方法的信息所属事务（判断 2xx 归属 INVITE）
}

func (c *Call) AddMsg(m *sip.Message) { c.Msgs = append(c.Msgs, m) }

// State 对话状态机。
type State int

const (
	StateNull State = iota
	StateTrying
	StateRinging
	StateAnswered
	StateEnded
)

var stateNames = [...]string{"null", "trying", "ringing", "answered", "ended"}

func (s State) String() string { return stateNames[s] }
