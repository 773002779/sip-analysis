// Package config 加载 agent/server 的 YAML 配置并做校验与默认值填充。
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// MaxAgentIDLen 是 agent_id 的最大字节长度：它同时是落库的 hop 名与 Web 展示
// 值，限制长度避免畸形客户端写入超长键。
const MaxAgentIDLen = 64

// ValidateAgentID 校验 agent_id：非空、长度 ≤ 64 字节、字符集 [A-Za-z0-9._-]。
// 配置加载、gRPC 上报与单机直连共用这一处规则，避免三处校验漂移。
// 错误信息为中文，并给出整个 id（非 ASCII 字符按 rune 展示，不输出乱码单字节）。
func ValidateAgentID(id string) error { return validateName("agent_id", id) }

// ValidateTenantName 校验 project/env：与 agent_id 相同的长度与字符集规则。
func ValidateTenantName(kind, v string) error { return validateName(kind, v) }

func validateName(kind, v string) error {
	if v == "" {
		return fmt.Errorf("%s 为空", kind)
	}
	if len(v) > MaxAgentIDLen {
		return fmt.Errorf("%s 过长（%d 字节，最多 %d）：%q", kind, len(v), MaxAgentIDLen, v)
	}
	for i := 0; i < len(v); {
		c := v[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(v[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("%s 含非法字节 %#x（值=%q；仅允许字母、数字、'.'、'_'、'-'）", kind, v[i], v)
		}
		return fmt.Errorf("%s 含非法字符 %q（值=%q；仅允许字母、数字、'.'、'_'、'-'）", kind, r, v)
	}
	return nil
}

// ValidateProjectName 在租户名校验之上禁止全局保留名 __global__：它是
// 知识库/自定义规则全局默认条目的保留作用域（store.GlobalProject），
// 用户项目不得占用，否则诊断回落会把全局条目误归到这个项目。
func ValidateProjectName(v string) error {
	if v == "__global__" {
		return errors.New("项目名 __global__ 为全局默认保留名，不能使用")
	}
	return validateName("project", v)
}

// AgentConfig 是 agent 角色配置。
type AgentConfig struct {
	AgentID           string `yaml:"agent_id"`
	Project           string `yaml:"project"` // 项目（租户）；默认 default
	Env               string `yaml:"env"`     // 环境（一套集群）；默认 default
	Host              string `yaml:"host"`
	ServerAddr        string `yaml:"server_addr"`
	MetricsAddr       string `yaml:"metrics_addr"`
	Iface             string `yaml:"iface"`
	BPF               string `yaml:"bpf"`
	ReplayPcap        string `yaml:"replay_pcap"`
	RingDir           string `yaml:"ring_dir"`
	RingBytes         int64  `yaml:"ring_bytes"`
	BatchMs              int    `yaml:"batch_ms"`
	QueueSize            int    `yaml:"queue_size"`
	StreamIntervalSec    int    `yaml:"stream_interval_sec"`
	HeartbeatIntervalSec int    `yaml:"heartbeat_interval_sec"` // 状态心跳间隔秒，默认 15
	SIPPorts             []int  `yaml:"sip_ports"`              // 额外识别的 SIP UDP 端口（默认含 5060）
	Components           []Component `yaml:"components,omitempty"` // M11：可选本地多组件分流声明（优先级低于控制台心跳下发）

	// M8 原始包上送：包批与 SIP/流批分队列（内存上界扎死），双闸门限流。
	PacketsEnabled          *bool `yaml:"packets_enabled"`              // 默认 true；false 时零开销
	PacketBatchBytes        int64 `yaml:"packet_batch_bytes"`           // 单包批字节阈值，默认 1MB
	PacketsQueueBytes       int64 `yaml:"packets_queue_bytes"`          // 包队列字节上界，默认 32MB
	PacketsRateLimitByteSec int64 `yaml:"packets_rate_limit_bytes_sec"` // agent 出口令牌桶，默认 8MB/s
}

// PacketsEnabled 默认开启：包上送是 M8 的主路径，配置缺省即生效。
func (c AgentConfig) ArePacketsEnabled() bool { return c.PacketsEnabled == nil || *c.PacketsEnabled }

// Component 是拓扑清单里的一个组件（kamailio/FS/rtpengine/终端/…）。
// M11 起支持单主机单 Agent 按组件分别采集上报：SIPPorts 区分同 IP 不同端口组件，
// AgentID 显式记录由哪个物理采集 Agent 负责采集（空时兼容同名 agent 或按本机 IP 自动关联）。
type Component struct {
	Name     string   `yaml:"name" json:"name"`
	Role     string   `yaml:"role" json:"role"` // endpoint|sip-proxy|b2bua|media-relay|nat|other
	IPs      []string `yaml:"ips" json:"ips"`
	SIPPorts []int    `yaml:"sip_ports,omitempty" json:"sipPorts,omitempty"`
	AgentID  string   `yaml:"agent_id,omitempty" json:"agentId,omitempty"`
}

// 组件角色（拓扑着色、R-NAT-01 中继白名单与 R-HOP-02 媒体能力门控使用）。
const (
	RoleEndpoint   = "endpoint"
	RoleSIPProxy   = "sip-proxy"
	RoleB2BUA      = "b2bua"
	RoleMediaRelay = "media-relay"
	RoleNAT        = "nat"
	RoleOther      = "other"
)

// MediaCapable 判断该角色的组件是否应在通路上看到媒体。信令代理
// （sip-proxy）通常旁路媒体，不参与 R-HOP-02 的“有信令就该有媒体”比较。
func MediaCapable(role string) bool {
	switch role {
	case RoleSIPProxy:
		return false
	case RoleEndpoint, RoleB2BUA, RoleMediaRelay, RoleNAT:
		return true
	}
	return true // 未知角色保持旧行为，避免旧配置静默丢规则
}

// TopologyConfig 是组件清单配置（自动发现之外的人工标注）。
type TopologyConfig struct {
	Components []Component `yaml:"components"`
}

// AIConfig 是根因分析配置：接口格式 api_format 二选一（openai=OpenAI 兼容
// /chat/completions；anthropic=Anthropic /messages），APIKey 只从环境变量或
// 运行时设置读取，不落配置文件；Enabled 为 false 时整条 AI 链路关闭。
type AIConfig struct {
	Enabled         *bool   `yaml:"enabled"`
	BaseURL         string  `yaml:"base_url"`
	APIFormat       string  `yaml:"api_format"` // openai（默认）| anthropic
	Model           string  `yaml:"model"`
	APIKeyEnv       string  `yaml:"api_key_env"`
	TimeoutMs       int     `yaml:"timeout_ms"`
	MaxTokens       int     `yaml:"max_tokens"`
	Temperature     float64 `yaml:"temperature"`
	Trigger         string  `yaml:"trigger"` // uncovered|manual|always
	TokenLimitDay   int64   `yaml:"token_limit_day"`
	TokenLimitWeek  int64   `yaml:"token_limit_week"`
	TokenLimitMonth int64   `yaml:"token_limit_month"`
}

// AdminConfig 是管理员认证与密钥加密配置（M7.2）。
type AdminConfig struct {
	SessionHours int    `yaml:"session_hours"`
	MasterKey    string `yaml:"master_key"`
}

const defaultSessionHours = 12

// HEPConfig 是 server 的 HEP3 采集入口配置（M8）：UDP 监听 + capture-id 租户映射。
// Enabled 为 false（默认）时整个入口不启动。
// M12.2：除 UDP 外支持 TCP 明文与 TCP+TLS（homer/heplify 等采集器经 TCP 上报，
// 或跨不可信网段需 TLS 加密）——udp_listen_addr / tcp_listen_addr 各自独立开关，
// 同一套 capture-id 映射与解析管线。
type HEPConfig struct {
	Enabled       bool                    `yaml:"enabled"`
	ListenAddr    string                  `yaml:"listen_addr"`      // UDP 地址，默认 :9060
	MaxMsgsPerSec int                     `yaml:"max_msgs_per_sec"` // 全局令牌桶；≤0 用默认
	CaptureIDs    map[string]HEPCaptureID `yaml:"capture_ids"`

	// M12.2 TCP/TLS 上报通道：tcp_listen_addr 非空即启用 TCP 明文监听；
	// tls_listen_addr 非空即启用 TCP+TLS 监听。TLS 服务端证书必配（cert+key），
	// ca_file 可选——配置时启用 mTLS（校验客户端证书）。
	TCPListenAddr string       `yaml:"tcp_listen_addr"` // TCP 明文监听（空=不启用）
	TLSListenAddr string       `yaml:"tls_listen_addr"` // TCP+TLS 监听（空=不启用）
	TLSCertFile   string       `yaml:"tls_cert_file"`
	TLSKeyFile    string       `yaml:"tls_key_file"`
	TLSCAFile     string       `yaml:"tls_ca_file"` // 非空 = mTLS（要求并校验客户端证书）
	MaxMsgBytes   int          `yaml:"max_msg_bytes"` // 单条 HEP 报文上限（防未校验长度撑爆内存），默认 65535
}

// HEPCaptureID 是一个 capture-id 的归属三元组：上报者身份（agent_id，即 hop）
// 与租户。kamailio HEP 信令与 rtpengine RTCP 统计各占一个 id，单组件二选一防双计。
type HEPCaptureID struct {
	AgentID string `yaml:"agent_id"`
	Project string `yaml:"project"`
	Env     string `yaml:"env"`
}

const (
	defaultHEPAddr       = ":9060"
	defaultHEPMsgsPerSec = 500
	// defaultHEPMaxMsgBytes 单条 HEP 报文上限：UDP 数据报天然 ≤65535，TCP 流式
	// 上报必须显式限长（2B 长度前缀字段可伪造超大值，未校验会撑爆内存）。
	defaultHEPMaxMsgBytes = 65535
)

// EvidenceConfig 是 server 侧统一证据配置（M8）：agent 上送的原始包落
// <dir>/<project>/<env>/<agent>/ring-{0,1}.pcap。零值（未配置段）= 不落盘。
type EvidenceConfig struct {
	Dir                    string `yaml:"dir"`                         // 默认 /var/lib/siptrace/pcap
	RingBytes              int64  `yaml:"ring_bytes"`                  // 每环封顶，默认 2GB
	IngestRateLimitByteSec int64  `yaml:"ingest_rate_limit_bytes_sec"` // 每 agent 收包令牌桶，默认 32MB/s
	MaxOpenRings           int    `yaml:"max_open_rings"`              // 活跃环 fd 上限（LRU 关闭），默认 16
}

// WebRTCToken 是浏览器 WebRTC 软电话遥测上报的鉴权令牌与固定租户绑定。
// 客户端上报只携带 Token，租户由服务端查表确定，防止前端伪造项目归属。
type WebRTCToken struct {
	Name    string `yaml:"name"`
	Token   string `yaml:"token"`
	Project string `yaml:"project"`
	Env     string `yaml:"env"`
}

// WebRTCConfig 是浏览器 WebRTC 遥测接收接口配置（M11）。
type WebRTCConfig struct {
	Enabled        bool          `yaml:"enabled"`
	AllowedOrigins []string      `yaml:"allowed_origins"` // CORS 允许来源；空则允许 *
	Tokens         []WebRTCToken `yaml:"tokens"`
}

// ServerConfig 是 server 角色配置。
type ServerConfig struct {
	ListenAddr     string         `yaml:"listen_addr"`
	DBPath         string         `yaml:"db"`
	WebAddr        string         `yaml:"web_addr"`
	Web            *bool          `yaml:"web"`
	IdleTimeoutSec int            `yaml:"idle_timeout_sec"`
	RetentionDays  int            `yaml:"retention_days"`
	B2BUAWindowMs  int64          `yaml:"b2bua_window_ms"`
	Topology       TopologyConfig `yaml:"topology"`
	AI             AIConfig       `yaml:"ai"`
	Admin          AdminConfig    `yaml:"admin"`
	HEP            HEPConfig      `yaml:"hep"`
	Evidence       EvidenceConfig `yaml:"evidence"`
	WebRTC         WebRTCConfig   `yaml:"webrtc"`
}

// AIEnabled 返回 AI 根因分析是否启用：未配置时默认关闭。
func (c ServerConfig) AIEnabled() bool {
	return c.AI.Enabled != nil && *c.AI.Enabled
}

// WebEnabled 返回 Web 界面是否启用：未配置时默认启用。
func (c ServerConfig) WebEnabled() bool {
	return c.Web == nil || *c.Web
}

// LoadAgent 加载并校验 agent 配置。
func LoadAgent(path string) (AgentConfig, error) {
	var c AgentConfig
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setAgentDefaults(&c)
	if c.AgentID == "" {
		return c, errors.New("配置缺少 agent_id")
	}
	if err := ValidateAgentID(c.AgentID); err != nil {
		return c, err
	}
	if err := ValidateTenantName("project", c.Project); err != nil {
		return c, err
	}
	if err := ValidateTenantName("env", c.Env); err != nil {
		return c, err
	}
	if c.ServerAddr == "" {
		return c, errors.New("配置缺少 server_addr")
	}
	if err := validateAgentValues(c); err != nil {
		return c, err
	}
	if err := ValidateComponents(c.Components); err != nil {
		return c, err
	}
	return c, nil
}

// LoadStandalone 加载 standalone（单机）配置：与 LoadAgent 相同的解码与默认值，
// 但只要求 agent_id——单机不经 gRPC，无需 server_addr。取值校验保持一致。
func LoadStandalone(path string) (AgentConfig, error) {
	var c AgentConfig
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setAgentDefaults(&c)
	if c.AgentID == "" {
		return c, errors.New("配置缺少 agent_id")
	}
	if err := ValidateAgentID(c.AgentID); err != nil {
		return c, err
	}
	if err := ValidateTenantName("project", c.Project); err != nil {
		return c, err
	}
	if err := ValidateTenantName("env", c.Env); err != nil {
		return c, err
	}
	if err := validateAgentValues(c); err != nil {
		return c, err
	}
	if err := ValidateComponents(c.Components); err != nil {
		return c, err
	}
	return c, nil
}

// validateAgentValues 校验 agent 侧数值项必须为正数（零值已由默认值填充）。
func validateAgentValues(c AgentConfig) error {
	if c.BatchMs <= 0 || c.QueueSize <= 0 || c.StreamIntervalSec <= 0 || c.RingBytes <= 0 {
		return fmt.Errorf("取值非法：batch_ms/queue_size/stream_interval_sec/ring_bytes 必须为正数")
	}
	// M8 包上送字段：显式配置了才校验（默认值由 setAgentDefaults 填充为正数）。
	if c.PacketBatchBytes < 0 || c.PacketsQueueBytes < 0 || c.PacketsRateLimitByteSec < 0 {
		return fmt.Errorf("取值非法：packet_batch_bytes/packets_queue_bytes/packets_rate_limit_bytes_sec 不能为负数")
	}
	return nil
}

// LoadServer 加载并校验 server 配置。
func LoadServer(path string) (ServerConfig, error) {
	var c ServerConfig
	// admin.session_hours 默认 12，但显式写 0 属于配置错误而非“未配置”：
	// 先填入默认值再解码，YAML 中出现的 0 会覆盖它并被 validateAdmin 拒绝。
	c.Admin.SessionHours = defaultSessionHours
	if err := decode(path, &c); err != nil {
		return c, err
	}
	setServerDefaults(&c)
	if c.DBPath == "" {
		return c, errors.New("配置缺少 db")
	}
	if c.IdleTimeoutSec <= 0 || c.RetentionDays <= 0 || c.B2BUAWindowMs <= 0 {
		return c, fmt.Errorf("取值非法：idle_timeout_sec/retention_days/b2bua_window_ms 必须为正数")
	}
	if err := validateTopology(c.Topology); err != nil {
		return c, err
	}
	if err := validateAI(c.AI); err != nil {
		return c, err
	}
	if err := validateAdmin(c.Admin); err != nil {
		return c, err
	}
	if err := validateHEP(c.HEP); err != nil {
		return c, err
	}
	if err := validateEvidence(c.Evidence); err != nil {
		return c, err
	}
	if err := validateWebRTC(c.WebRTC); err != nil {
		return c, err
	}
	return c, nil
}

func validateWebRTC(w WebRTCConfig) error {
	if !w.Enabled {
		return nil
	}
	seen := map[string]bool{}
	for i, t := range w.Tokens {
		if strings.TrimSpace(t.Token) == "" {
			return fmt.Errorf("webrtc.tokens[%d].token 不能为空", i)
		}
		if seen[t.Token] {
			return fmt.Errorf("webrtc.tokens 存在重复 token")
		}
		seen[t.Token] = true
		// M12：project/env 允许留空——留空表示「Token 不绑定固定租户」，
		// 上报由载荷携带 (project, env) 且服务端校验租户已登记；配置了则
		// 以绑定为准（防前端伪造归属）。二者只要出现其一必须合法成对。
		if t.Project == "" && t.Env == "" {
			continue
		}
		if err := ValidateTenantName("project", t.Project); err != nil {
			return fmt.Errorf("webrtc.tokens[%d].project: %w", i, err)
		}
		if err := ValidateTenantName("env", t.Env); err != nil {
			return fmt.Errorf("webrtc.tokens[%d].env: %w", i, err)
		}
	}
	return nil
}

// validateHEP 校验 HEP 入口配置：启用时 UDP/TCP/TLS 至少监听一个，capture-id
// 映射必须齐备，每个 capture-id 的三元组走与 agent_id/project/env 相同的校验；
// TLS 监听必须配齐证书对，配了 CA 即要求 mTLS 证书文件也齐备。
func validateHEP(h HEPConfig) error {
	if !h.Enabled {
		return nil
	}
	if h.ListenAddr == "" && h.TCPListenAddr == "" && h.TLSListenAddr == "" {
		return errors.New("hep.enabled 时 hep.listen_addr / hep.tcp_listen_addr / hep.tls_listen_addr 至少配置一个")
	}
	if h.MaxMsgsPerSec < 0 {
		return errors.New("hep.max_msgs_per_sec 不能为负数")
	}
	if h.MaxMsgBytes < 0 {
		return errors.New("hep.max_msg_bytes 不能为负数")
	}
	if h.TLSListenAddr != "" {
		if h.TLSCertFile == "" || h.TLSKeyFile == "" {
			return errors.New("hep.tls_listen_addr 启用时 hep.tls_cert_file 与 hep.tls_key_file 必须同时配置")
		}
	}
	if (h.TLSCertFile != "" || h.TLSKeyFile != "" || h.TLSCAFile != "") && h.TLSListenAddr == "" {
		return errors.New("hep.tls_cert_file/tls_key_file/tls_ca_file 只在 hep.tls_listen_addr 启用时有意义")
	}
	if len(h.CaptureIDs) == 0 {
		return errors.New("hep.enabled 时 hep.capture_ids 不能为空（至少映射一个 capture-id）")
	}
	for cid, m := range h.CaptureIDs {
		if cid == "" {
			return errors.New("hep.capture_ids 存在空 capture-id 键")
		}
		if err := ValidateAgentID(m.AgentID); err != nil {
			return fmt.Errorf("hep.capture_ids[%s].agent_id: %w", cid, err)
		}
		if err := ValidateTenantName("project", m.Project); err != nil {
			return fmt.Errorf("hep.capture_ids[%s].project: %w", cid, err)
		}
		if err := ValidateTenantName("env", m.Env); err != nil {
			return fmt.Errorf("hep.capture_ids[%s].env: %w", cid, err)
		}
	}
	return nil
}

// validateEvidence 校验证据落盘配置：零值（未配置段）= 不落盘，允许；
// 显式给出任何字段时其余取默认值，负数拒绝。
func validateEvidence(e EvidenceConfig) error {
	if e.RingBytes < 0 || e.IngestRateLimitByteSec < 0 || e.MaxOpenRings < 0 {
		return fmt.Errorf("取值非法：evidence.ring_bytes/ingest_rate_limit_bytes_sec/max_open_rings 不能为负数")
	}
	return nil
}

// validateAdmin 校验会话时长与主密钥格式。master_key 允许为空（未用 AI Key
// 的部署不受影响），非空时必须是 64 位 hex 或 32 字节 base64——具体解码由
// config.ParseMasterKey 完成，这里只做启动期快速失败。
func validateAdmin(a AdminConfig) error {
	if a.SessionHours <= 0 || a.SessionHours > 24*30 {
		return fmt.Errorf("取值非法：admin.session_hours 必须在 1..720 之间")
	}
	if a.MasterKey == "" {
		return nil
	}
	if _, err := ParseMasterKey(a.MasterKey); err != nil {
		return err
	}
	return nil
}

// ParseMasterKey 解析 AES-256 主密钥：64 位十六进制或 32 字节 base64。
func ParseMasterKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("admin.master_key 为空")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("admin.master_key 非法：需为 64 位十六进制或 32 字节 base64（AES-256）")
}

// ValidateComponents 校验组件清单：名字唯一、角色合法、IP 可解析。
// 管理 API（M7.2）保存环境组件时复用同一口径。
func ValidateComponents(components []Component) error {
	seen := map[string]bool{}
	for _, cp := range components {
		if cp.Name == "" {
			return errors.New("topology.components 存在空 name")
		}
		if seen[cp.Name] {
			return fmt.Errorf("topology.components 组件名重复：%q", cp.Name)
		}
		seen[cp.Name] = true
		switch cp.Role {
		case "", RoleEndpoint, RoleSIPProxy, RoleB2BUA, RoleMediaRelay, RoleNAT, RoleOther:
		default:
			return fmt.Errorf("topology 组件 %q 的 role 非法：%q（可选 endpoint/sip-proxy/b2bua/media-relay/nat/other）", cp.Name, cp.Role)
		}
		for _, ip := range cp.IPs {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("topology 组件 %q 的 IP 非法：%q", cp.Name, ip)
			}
		}
		for _, p := range cp.SIPPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("topology 组件 %q 的 sip_ports 非法：%d（1..65535）", cp.Name, p)
			}
		}
		if cp.AgentID != "" {
			if err := ValidateAgentID(cp.AgentID); err != nil {
				return fmt.Errorf("topology 组件 %q 的 agent_id: %w", cp.Name, err)
			}
		}
	}
	return nil
}

// validateTopology 校验组件清单：名字唯一、角色合法、IP 可解析。
// 组件清单是可选的：未配置时拓扑图退回“观测 IP 自动成节点”。
func validateTopology(t TopologyConfig) error { return ValidateComponents(t.Components) }

// validateAI 只在启用时校验必填项，避免未用 AI 的部署被默认值卡住。
func validateAI(a AIConfig) error {
	if a.Enabled == nil || !*a.Enabled {
		return nil
	}
	if a.BaseURL == "" {
		return errors.New("ai.base_url 为空（OpenAI 兼容端点，如 http://127.0.0.1:11434/v1）")
	}
	if a.Model == "" {
		return errors.New("ai.model 为空")
	}
	switch a.APIFormat {
	case "", "openai", "anthropic":
	default:
		return fmt.Errorf("ai.api_format 非法：%q（可选 openai/anthropic）", a.APIFormat)
	}
	switch a.Trigger {
	case "uncovered", "manual", "always":
	default:
		return fmt.Errorf("ai.trigger 非法：%q（可选 uncovered/manual/always）", a.Trigger)
	}
	if a.TimeoutMs <= 0 || a.MaxTokens <= 0 {
		return errors.New("ai.timeout_ms/ai.max_tokens 必须为正数")
	}
	if a.Temperature < 0 || a.Temperature > 2 {
		return fmt.Errorf("ai.temperature 非法：%v（0..2）", a.Temperature)
	}
	if a.TokenLimitDay < 0 || a.TokenLimitWeek < 0 || a.TokenLimitMonth < 0 {
		return errors.New("ai.token_limit_* 不能为负数")
	}
	return nil
}

func decode(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开配置 %s 失败: %w", path, err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			// 空文件视为空配置，交由后续校验给出中文错误。
			return nil
		}
		return fmt.Errorf("解析配置 %s 失败: %w", path, err)
	}
	return nil
}

func setAgentDefaults(c *AgentConfig) {
	if c.Project == "" {
		c.Project = "default"
	}
	if c.Env == "" {
		c.Env = "default"
	}
	if c.MetricsAddr == "" {
		c.MetricsAddr = ":9100"
	}
	if c.BPF == "" {
		c.BPF = "udp and (port 5060 or (portrange 10000-65535))"
	}
	if c.RingDir == "" {
		c.RingDir = "data/pcap"
	}
	if c.RingBytes == 0 {
		c.RingBytes = 2 << 30
	}
	if c.BatchMs == 0 {
		c.BatchMs = 200
	}
	if c.QueueSize == 0 {
		c.QueueSize = 4096
	}
	if c.StreamIntervalSec == 0 {
		c.StreamIntervalSec = 5
	}
	if c.HeartbeatIntervalSec <= 0 {
		c.HeartbeatIntervalSec = 15
	}
	if len(c.SIPPorts) == 0 {
		c.SIPPorts = []int{5060}
	}
	if c.Iface == "" && c.ReplayPcap == "" {
		c.Iface = "auto"
	}
	// M8 包上送默认值：启用（默认）、1MB 批、32MB 队列上界、8MB/s 出口限速。
	if c.PacketBatchBytes == 0 {
		c.PacketBatchBytes = 1 << 20
	}
	if c.PacketsQueueBytes == 0 {
		c.PacketsQueueBytes = 32 << 20
	}
	if c.PacketsRateLimitByteSec == 0 {
		c.PacketsRateLimitByteSec = 8 << 20
	}
	if c.Host == "" {
		if h, err := os.Hostname(); err == nil {
			c.Host = h
		}
	}
}

func setServerDefaults(c *ServerConfig) {
	if c.ListenAddr == "" {
		c.ListenAddr = ":9090"
	}
	if c.WebAddr == "" {
		c.WebAddr = ":8080"
	}
	if c.IdleTimeoutSec == 0 {
		c.IdleTimeoutSec = 60
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = 7
	}
	if c.B2BUAWindowMs == 0 {
		c.B2BUAWindowMs = 2000
	}
	if c.AI.TimeoutMs == 0 {
		c.AI.TimeoutMs = 20000
	}
	if c.AI.MaxTokens == 0 {
		// 2048：中文根因 JSON（含 chain/evidence/next_steps）实测 800–1600 token，
		// 1200 会被截断成半截 JSON（M9.2：客户端已可识别截断并报可读错误）。
		c.AI.MaxTokens = 2048
	}
	if c.AI.APIKeyEnv == "" {
		c.AI.APIKeyEnv = "SIPTRACE_AI_API_KEY"
	}
	if c.AI.Trigger == "" {
		// M14 起默认 manual：通话完成只用规则判定，AI 诊断由人发起（详情页
		// 「深度诊断」）。要自动触发须显式配 uncovered/always（server.yaml 或
		// 管理台覆盖均可）。
		c.AI.Trigger = "manual"
	}
	if c.HEP.Enabled {
		if c.HEP.ListenAddr == "" {
			c.HEP.ListenAddr = defaultHEPAddr
		}
		if c.HEP.MaxMsgsPerSec == 0 {
			c.HEP.MaxMsgsPerSec = defaultHEPMsgsPerSec
		}
		if c.HEP.MaxMsgBytes == 0 {
			c.HEP.MaxMsgBytes = defaultHEPMaxMsgBytes
		}
	}
	if c.Evidence.Dir == "" {
		c.Evidence.Dir = "/var/lib/siptrace/pcap"
	}
	if c.Evidence.RingBytes == 0 {
		c.Evidence.RingBytes = 2 << 30
	}
	if c.Evidence.IngestRateLimitByteSec == 0 {
		c.Evidence.IngestRateLimitByteSec = 32 << 20
	}
	if c.Evidence.MaxOpenRings == 0 {
		c.Evidence.MaxOpenRings = 16
	}
}
