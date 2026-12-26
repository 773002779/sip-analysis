package agent

import (
	"log"
	"sort"
	"strings"
	"sync"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

// ComponentRouter 是单主机单 Agent 的按组件分流路由器（M11）：
// 合并三层规则：
//  1. 控制台经 HeartbeatAck.AssignedComponents 热下发的绑定规则（最高优先级，15s 内热生效）；
//  2. Agent 本地 YAML 的 components 声明；
//  3. 启动时自动识别到的具名组件（DiscoverLocal）。
//
// 每条 SIP 与 RTP 报文均经路由器确定性归入所属逻辑组件名（作为上报的 component/hop），
// 从而实现「一台主机部署一个 Agent，按组件分别采集与上报」。
type ComponentRouter struct {
	mu          sync.RWMutex
	consoleSet  bool // 是否已收到控制台下发的绑定规则
	console     []config.Component
	local       []config.Component
	discovered  []config.Component
	localIPs    map[string]bool
	defaultSIP  map[int]bool
}

// NewComponentRouter 构造分流路由器。
func NewComponentRouter(cfg config.AgentConfig, disc DiscoveryResult) *ComponentRouter {
	r := &ComponentRouter{
		local:      append([]config.Component(nil), cfg.Components...),
		localIPs:   map[string]bool{},
		defaultSIP: map[int]bool{5060: true},
	}
	for _, ip := range disc.LocalIPs {
		r.localIPs[ip] = true
	}
	for _, p := range cfg.SIPPorts {
		if p > 0 && p <= 65535 {
			r.defaultSIP[p] = true
		}
	}
	for _, p := range disc.SIPPorts {
		if p > 0 && p <= 65535 {
			r.defaultSIP[p] = true
		}
	}
	for _, dc := range disc.Components {
		if dc.Name == "" {
			continue
		}
		ips := dc.IPs
		if len(ips) == 0 && dc.IP != "" {
			ips = []string{dc.IP}
		}
		r.discovered = append(r.discovered, config.Component{
			Name:     dc.Name,
			Role:     dc.Role,
			IPs:      ips,
			SIPPorts: dc.Ports,
		})
	}
	return r
}

// UpdateApplied 应用服务端经 HeartbeatAck 下发的控制台组件绑定规则（热生效）。
// 当服务端下发非空绑定列表时立即覆盖本地自识别作为权威分流表；下发空列表时保留本地/自识别规则。
func (r *ComponentRouter) UpdateApplied(rules []*ingestpb.ComponentRule) {
	if len(rules) == 0 {
		return
	}
	next := make([]config.Component, 0, len(rules))
	var names []string
	for _, cr := range rules {
		name := strings.TrimSpace(cr.GetName())
		if name == "" {
			continue
		}
		ips := make([]string, 0, len(cr.GetIps()))
		for _, ip := range cr.GetIps() {
			if s := strings.TrimSpace(ip); s != "" {
				ips = append(ips, s)
			}
		}
		sipPorts := make([]int, 0, len(cr.GetSipPorts()))
		for _, p := range cr.GetSipPorts() {
			if p > 0 && p <= 65535 {
				sipPorts = append(sipPorts, int(p))
			}
		}
		rtpPorts := make([]int, 0, len(cr.GetRtpPorts()))
		for _, p := range cr.GetRtpPorts() {
			if p > 0 && p <= 65535 {
				rtpPorts = append(rtpPorts, int(p))
			}
		}
		next = append(next, config.Component{
			Name:     name,
			Role:     strings.TrimSpace(cr.GetRole()),
			IPs:      ips,
			SIPPorts: sipPorts,
		})
		names = append(names, name)
	}
	if len(next) == 0 {
		return
	}
	r.mu.Lock()
	changed := !sameComponentRules(r.console, next) || !r.consoleSet
	r.console = next
	r.consoleSet = true
	r.mu.Unlock()
	if changed {
		log.Printf("agent 按组件分流规则已按控制台配置热更新：%s", strings.Join(names, ", "))
	}
}

// AllSIPPorts 返回当前分流规则与默认配置合并后的全部 SIP 监听端口集合。
func (r *ComponentRouter) AllSIPPorts() map[int]bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[int]bool, len(r.defaultSIP)+8)
	for p := range r.defaultSIP {
		out[p] = true
	}
	for _, group := range [][]config.Component{r.console, r.local, r.discovered} {
		for _, c := range group {
			for _, p := range c.SIPPorts {
				if p > 0 && p <= 65535 {
					out[p] = true
				}
			}
		}
	}
	return out
}

// ClassifySIP 判定一条 SIP 报文归属的组件名（hop）：
//  1. 优先按 (dst_ip, dst_port) 匹配（信令发往本机组件，直接契合 LadderChart 的 to=NodeName(hop) 语义，
//     且同 IP 上不同 SIP 端口如 kamailio:5060 与 freeswitch:5080 可精确分流）；
//  2. 若目的 IP 非本机任何已知组件（外发至对端），则按 (src_ip, src_port) 匹配发出该报文的本机组件；
//  3. 无法明确判定时返回空串，由服务端按组件清单与 agent_id 兜底，避免错归。
func (r *ComponentRouter) ClassifySIP(srcIP string, srcPort int, dstIP string, dstPort int) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	comps := r.activeLocked()
	if len(comps) == 0 {
		return ""
	}
	if name := matchEndpoint(comps, dstIP, dstPort, true); name != "" {
		return name
	}
	if name := matchEndpoint(comps, srcIP, srcPort, true); name != "" {
		return name
	}
	return ""
}

// ClassifyRTP 判定一条 RTP/RTCP 报文归属的组件名（hop）：
//  1. 优先按精确 IP + 端口匹配本机组件；
//  2. 若有多个媒体能力组件（如 b2bua 与 media-relay），优先匹配 media-relay 再按 IP 精确命中；
//  3. 无法判定时返回空串（由服务端按 agent_id / 清单兜底）。
func (r *ComponentRouter) ClassifyRTP(srcIP string, srcPort int, dstIP string, dstPort int) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	comps := r.activeLocked()
	if len(comps) == 0 {
		return ""
	}
	// 若只有一个组件直接命中其 IP（单组件场景或单媒体节点），立即返回。
	if name := matchMediaEndpoint(comps, srcIP, srcPort); name != "" {
		return name
	}
	if name := matchMediaEndpoint(comps, dstIP, dstPort); name != "" {
		return name
	}
	return ""
}

func (r *ComponentRouter) activeLocked() []config.Component {
	if r.consoleSet && len(r.console) > 0 {
		return r.console
	}
	if len(r.local) > 0 {
		return r.local
	}
	return r.discovered
}

func matchEndpoint(comps []config.Component, ip string, port int, isSIP bool) string {
	if ip == "" {
		return ""
	}
	var wildcardMatch string
	for _, c := range comps {
		if !componentHasIP(c, ip) {
			continue
		}
		ports := c.SIPPorts
		if len(ports) > 0 {
			for _, p := range ports {
				if p == port {
					return c.Name
				}
			}
			continue
		}
		// 该组件未限定 SIP 端口：记作通配候选（优先精确端口命中）
		if wildcardMatch == "" {
			wildcardMatch = c.Name
		}
	}
	return wildcardMatch
}

func matchMediaEndpoint(comps []config.Component, ip string, port int) string {
	if ip == "" {
		return ""
	}
	// 优先精确匹配包含该端口的组件，其次 media-relay，再其次首个含该 IP 的媒体能力组件。
	var relayMatch, anyMatch string
	for _, c := range comps {
		if !componentHasIP(c, ip) {
			continue
		}
		for _, p := range c.SIPPorts {
			if p == port {
				return c.Name
			}
		}
		if c.Role == config.RoleMediaRelay || c.Role == config.RoleNAT {
			if relayMatch == "" {
				relayMatch = c.Name
			}
			continue
		}
		if config.MediaCapable(c.Role) && anyMatch == "" {
			anyMatch = c.Name
		}
	}
	if relayMatch != "" {
		return relayMatch
	}
	return anyMatch
}

func componentHasIP(c config.Component, ip string) bool {
	for _, x := range c.IPs {
		if x == ip || x == "0.0.0.0" || x == "::" {
			return true
		}
	}
	return false
}

func sameComponentRules(a, b []config.Component) bool {
	if len(a) != len(b) {
		return false
	}
	sig := func(list []config.Component) string {
		var parts []string
		for _, c := range list {
			ips := append([]string(nil), c.IPs...)
			sort.Strings(ips)
			ps := append([]int(nil), c.SIPPorts...)
			sort.Ints(ps)
			parts = append(parts, c.Name+"|"+c.Role+"|"+strings.Join(ips, ",")+"|"+joinInts(ps, ","))
		}
		sort.Strings(parts)
		return strings.Join(parts, ";")
	}
	return sig(a) == sig(b)
}
