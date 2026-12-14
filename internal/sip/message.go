package sip

// Message 是只读解析结果，仅提取排障所需头部。
type Message struct {
	Method     string // 请求方法（INVITE/BYE/…），响应为空
	Status     string // "200 OK" 形态，请求为空
	IsRequest  bool
	CallID     string
	FromTag    string
	ToTag      string
	FromURI    string // 排障视角的 From/To 地址，不含 tag 参数
	ToURI      string
	CSeqMethod string
	Ts         int64  // 抓包时间戳（unix 毫秒）；M1 解析器不赋值（零值），M2 流水线喂包时赋值，规则侧 R-SIG-04/05 依赖
	SrcIP      string // 包源 IP；M1 解析器不赋值（零值），M2 流水线喂包时赋值，规则侧 R-NAT-01 依赖
	Hop        string // 采集点标识；hop 由采集侧/收尾侧赋值；单机管线为空串（规则侧 R-SIG-03 按 hop 计重传）
	Raw        string // 原文（含 SDP 时截到头部区，SDP 由 sdp 包另行解析）
}
