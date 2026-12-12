package sip

// Message 是只读解析结果，仅提取排障所需头部。
type Message struct {
	Method     string // 请求方法（INVITE/BYE/…），响应为空
	Status     string // "200 OK" 形态，请求为空
	IsRequest  bool
	CallID     string
	FromTag    string
	ToTag      string
	CSeqMethod string
	Raw        string // 原文（含 SDP 时截到头部区，SDP 由 sdp 包另行解析）
}
