// discover.go：agent 启动时自动识别当前主机/容器 netns 内的网卡 IP、SIP 监听端口与常见 VoIP 组件。
//
// 识别策略（纯标准库，零外部依赖，Linux / Windows 均可编译运行）：
//  1. 网卡 IP：通过 net.Interfaces() 获取所有非 loopback 的活跃 IP；
//  2. 监听端口：在 Linux 上读取 /proc/net/udp、/proc/net/udp6、/proc/net/tcp（即使在 Docker
//     network_mode: container:<target> 侧车中，netns 监听端口表与业务容器共享，可直接看到
//     5060/5080/5061/22222 等 VoIP 端口）；
//  3. 进程名：在宿主机或共享 PID 命名空间下扫描 /proc/<pid>/comm 与 cmdline，识别常见组件
//     （kamailio / opensips / freeswitch / asterisk / rtpengine / sipp / baresip / pjsua 等）
//     并推断角色；在隔离 PID 的侧车容器中则结合端口特征给出组件角色与端口依据。
package agent

import (
	"bytes"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DiscoveredComponent 是 agent 自动识别到的一个本机组件候选（M11 支持同主机多 IP/多端口组件）。
type DiscoveredComponent struct {
	ID       string   `json:"id,omitempty"`
	IP       string   `json:"ip"`
	IPs      []string `json:"ips,omitempty"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	Ports    []int    `json:"ports,omitempty"`
	RTPPorts []int    `json:"rtpPorts,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
}

// DiscoveryResult 汇总一次本机探测的结果。
type DiscoveryResult struct {
	LocalIPs   []string
	SIPPorts   []int
	Components []DiscoveredComponent
}

type procSocket struct {
	inode string
	ip    string
	port  int
	proto string
}

// knownVoIPProcess 把进程名关键字映射到 (组件名, 角色)。
var knownVoIPProcess = []struct {
	key  string
	name string
	role string
}{
	{"kamailio", "kamailio", "sip-proxy"},
	{"opensips", "opensips", "sip-proxy"},
	{"freeswitch", "freeswitch", "b2bua"},
	{"asterisk", "asterisk", "b2bua"},
	{"rtpengine", "rtpengine", "media-relay"},
	{"baresip", "baresip", "endpoint"},
	{"pjsua", "pjsua", "endpoint"},
	{"sipp", "sipp", "endpoint"},
	{"linphone", "linphone", "endpoint"},
	{"microsip", "microsip", "endpoint"},
}

// 常见 SIP 监听端口（用于在无法读取 PID 的容器侧车里识别 SIP 端口）。
var commonSIPPorts = map[int]bool{
	5060: true, 5061: true, 5062: true, 5070: true, 5080: true, 5090: true,
}

// DiscoverLocal 探测当前运行环境中的本机 IP、SIP 端口与多组件候选（M11）：
//  1. 宿主机/共享 PID：通过 /proc/<pid>/fd socket inode ↔ /proc/net/{udp,tcp} 精确提取每个 VoIP 进程
//     绑定的 (ip, port) 并结合 cmdline 监听参数拆分多组件；
//  2. 隔离 PID 命名空间（如 Docker sidecar）：按 /proc/net/{udp,tcp} 精确绑定 IP 与端口特征识别组件。
func DiscoverLocal() DiscoveryResult {
	var res DiscoveryResult
	ips := collectLocalIPs()
	res.LocalIPs = ips

	udpSocks := readProcSockets("udp", "/proc/net/udp", "/proc/net/udp6")
	tcpSocks := readProcSockets("tcp", "/proc/net/tcp", "/proc/net/tcp6")
	udpPorts := uniqueSortedInts(socketPorts(udpSocks))
	tcpPorts := uniqueSortedInts(socketPorts(tcpSocks))
	allListen := uniqueSortedInts(append(udpPorts, tcpPorts...))

	var sipPorts []int
	var rtpPorts []int
	hasRtpengineCtrl := false
	for _, p := range allListen {
		if commonSIPPorts[p] {
			sipPorts = append(sipPorts, p)
		} else if p == 22222 || p == 2223 || p == 2224 {
			hasRtpengineCtrl = true
		} else if p >= 10000 && p <= 65535 {
			rtpPorts = append(rtpPorts, p)
		}
	}
	if len(sipPorts) == 0 {
		sipPorts = []int{5060}
	}
	res.SIPPorts = sipPorts

	primaryIP := ""
	if len(ips) > 0 {
		primaryIP = ips[0]
	}
	if primaryIP == "" {
		return res
	}

	procs := detectVoIPProcesses()
	if len(procs) > 0 {
		inodeMap := buildSocketInodeMap(append(udpSocks, tcpSocks...))
		// 按进程名聚合其所有 PID 的 socket，再按绑定 IP 拆分多实例（例如同机运行两个不同 IP 的 baresip，
		// 或 kamailio 多 worker 共享同一组 IP 自动合并为一个组件）。
		byName := map[string][]struct{ pid, name, role, cmdline string }{}
		var nameOrder []string
		for _, pr := range procs {
			if _, ok := byName[pr.name]; !ok {
				nameOrder = append(nameOrder, pr.name)
			}
			byName[pr.name] = append(byName[pr.name], pr)
		}
		for _, name := range nameOrder {
			group := byName[name]
			role := group[0].role
			// 对该进程名下所有 PID 分别提取精确绑定 IP，合并同 IP 实例、保留不同 IP 的同名多实例
			ipOrder := []string{}
			byIP := map[string]*DiscoveredComponent{}
			for _, pr := range group {
				compIPs, compSIP, compRTP := resolveProcessEndpoints(pr.pid, pr.cmdline, inodeMap, primaryIP, sipPorts, rtpPorts)
				// 排除非绑定 SIP 端口的控制端口（如 rtpengine 的 22222 控制口不应进 SIPPorts）
				var cleanSIP []int
				for _, p := range compSIP {
					if role == "media-relay" && (p == 22222 || p == 2223 || p == 2224) {
						continue
					}
					cleanSIP = append(cleanSIP, p)
				}
				key := strings.Join(compIPs, ",")
				dc, exists := byIP[key]
				if !exists {
					ports := cleanSIP
					ev := "进程 " + name
					if role == "media-relay" {
						if len(compRTP) > 0 {
							ports = samplePorts(compRTP, 4)
							ev += "，RTP 端口段"
						} else if len(ports) == 0 {
							ports = []int{22222}
						}
					} else if len(ports) > 0 {
						ev += "，SIP 端口 " + joinInts(ports, "/")
					}
					if len(compIPs) > 1 {
						ev += "，IP " + strings.Join(compIPs, ",")
					}
					dc = &DiscoveredComponent{
						ID:       name,
						IP:       compIPs[0],
						IPs:      compIPs,
						Name:     name,
						Role:     role,
						Ports:    uniqueSortedInts(ports),
						RTPPorts: samplePorts(compRTP, 4),
						Evidence: ev,
					}
					byIP[key] = dc
					ipOrder = append(ipOrder, key)
				} else {
					dc.Ports = uniqueSortedInts(append(dc.Ports, cleanSIP...))
					dc.RTPPorts = samplePorts(uniqueSortedInts(append(dc.RTPPorts, compRTP...)), 4)
				}
			}
			for _, k := range ipOrder {
				res.Components = append(res.Components, *byIP[k])
			}
		}
		return res
	}

	// 隔离 PID 命名空间（如 Docker sidecar 仅共享 netns）：根据精确绑定 IP 与监听端口特征给出候选组件。
	if hasRtpengineCtrl && !hasExplicitSIPListen(udpPorts, tcpPorts) {
		ports := samplePorts(rtpPorts, 4)
		if len(ports) == 0 {
			ports = []int{22222}
		}
		res.Components = append(res.Components, DiscoveredComponent{
			IP:       primaryIP,
			IPs:      []string{primaryIP},
			Name:     "",
			Role:     "media-relay",
			Ports:    ports,
			RTPPorts: samplePorts(rtpPorts, 4),
			Evidence: "netns 发现媒体中继控制/RTP 端口",
		})
		return res
	}

	if hasExplicitSIPListen(udpPorts, tcpPorts) {
		role := "endpoint"
		if hasIPForwarding() {
			role = "b2bua"
		}
		// 按具体绑定 IP（非 0.0.0.0）发现多 IP 监听组件；全部为 0.0.0.0 时归主 IP。
		bindIPs := explicitSIPBindIPs(append(udpSocks, tcpSocks...), primaryIP)
		for _, bip := range bindIPs {
			res.Components = append(res.Components, DiscoveredComponent{
				IP:       bip,
				IPs:      []string{bip},
				Name:     "",
				Role:     role,
				Ports:    sipPorts,
				Evidence: "netns 监听 SIP 端口 " + joinInts(sipPorts, "/"),
			})
		}
	}
	return res
}

func collectLocalIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var v4, v6 []string
	seen := map[string]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			s := ip.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			if ip.To4() != nil {
				v4 = append(v4, s)
			} else {
				v6 = append(v6, s)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return append(v4, v6...)
}

// readProcPorts 解析 Linux /proc/net/{udp,tcp}{,6} 中的本地监听端口（st=0A 或 UDP 绑定本地端口）。
func readProcPorts(paths ...string) []int {
	var ports []int
	seen := map[int]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// TCP 只收 LISTEN 状态（0A）；UDP 绑定端口（本地端口 > 0）。
			if strings.Contains(p, "tcp") && fields[3] != "0A" {
				continue
			}
			colon := strings.LastIndexByte(fields[1], ':')
			if colon < 0 {
				continue
			}
			port64, err := strconv.ParseUint(fields[1][colon+1:], 16, 16)
			if err != nil || port64 == 0 {
				continue
			}
			port := int(port64)
			if !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}
	sort.Ints(ports)
	return ports
}

func readProcSockets(proto string, paths ...string) []procSocket {
	var out []procSocket
	seen := map[string]bool{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			// TCP 只收 LISTEN 状态（0A）；UDP 绑定端口（本地端口 > 0）。
			if proto == "tcp" && fields[3] != "0A" {
				continue
			}
			addrHex, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			port64, err := strconv.ParseUint(portHex, 16, 16)
			if err != nil || port64 == 0 {
				continue
			}
			ip := parseProcIPHex(addrHex)
			inode := fields[9]
			k := inode + "|" + ip + "|" + strconv.FormatUint(port64, 10)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, procSocket{inode: inode, ip: ip, port: int(port64), proto: proto})
		}
	}
	return out
}

func socketPorts(socks []procSocket) []int {
	out := make([]int, 0, len(socks))
	for _, s := range socks {
		out = append(out, s.port)
	}
	return uniqueSortedInts(out)
}

func parseProcIPHex(addrHex string) string {
	b, err := hex.DecodeString(addrHex)
	if err != nil {
		return ""
	}
	switch len(b) {
	case 4:
		// /proc/net/udp 中 IPv4 按小端 32 位十六进制输出
		return net.IPv4(b[3], b[2], b[1], b[0]).String()
	case 16:
		return net.IP(b).String()
	}
	return ""
}

func buildSocketInodeMap(socks []procSocket) map[string][]procSocket {
	m := map[string][]procSocket{}
	for _, s := range socks {
		if s.inode == "" || s.inode == "0" {
			continue
		}
		m[s.inode] = append(m[s.inode], s)
	}
	return m
}

// resolveProcessEndpoints 结合 /proc/<pid>/fd socket inode 与 cmdline 参数提取该进程的 IP、SIP 端口与 RTP 端口。
func resolveProcessEndpoints(pid, cmdline string, inodeMap map[string][]procSocket, primaryIP string, fallbackSIP, fallbackRTP []int) (ips []string, sipPorts []int, rtpPorts []int) {
	ipSet := map[string]bool{}
	sipSet := map[int]bool{}
	rtpSet := map[int]bool{}

	if pid != "" {
		entries, err := os.ReadDir(filepath.Join("/proc", pid, "fd"))
		if err == nil {
			for _, e := range entries {
				target, err := os.Readlink(filepath.Join("/proc", pid, "fd", e.Name()))
				if err != nil || !strings.HasPrefix(target, "socket:[") {
					continue
				}
				inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				for _, s := range inodeMap[inode] {
					if s.ip != "" && s.ip != "0.0.0.0" && s.ip != "::" {
						ipSet[s.ip] = true
					}
					if commonSIPPorts[s.port] {
						sipSet[s.port] = true
					} else if s.port == 22222 || s.port == 2223 || s.port == 2224 {
						sipSet[s.port] = true
					} else if s.port >= 10000 && s.port <= 65535 {
						rtpSet[s.port] = true
					}
				}
			}
		}
	}

	// 从 cmdline 补充显式监听参数（如 -l udp:10.0.0.1:5060 或 --interface=10.0.0.2）
	for _, tok := range strings.Fields(strings.ReplaceAll(cmdline, "\x00", " ")) {
		if idx := strings.Index(tok, "udp:"); idx >= 0 {
			host, portStr, err := net.SplitHostPort(strings.TrimPrefix(tok[idx:], "udp:"))
			if err == nil {
				if pip := net.ParseIP(host); pip != nil && !pip.IsUnspecified() {
					ipSet[pip.String()] = true
				}
				if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
					sipSet[p] = true
				}
			}
		} else if strings.HasPrefix(tok, "--interface=") {
			val := strings.TrimPrefix(tok, "--interface=")
			if host, _, err := net.SplitHostPort(val); err == nil {
				val = host
			}
			if pip := net.ParseIP(val); pip != nil && !pip.IsUnspecified() {
				ipSet[pip.String()] = true
			}
		}
	}

	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	if len(ips) == 0 {
		ips = []string{primaryIP}
	}
	for p := range sipSet {
		sipPorts = append(sipPorts, p)
	}
	if len(sipPorts) == 0 {
		sipPorts = append([]int(nil), fallbackSIP...)
	} else {
		sort.Ints(sipPorts)
	}
	for p := range rtpSet {
		rtpPorts = append(rtpPorts, p)
	}
	if len(rtpPorts) == 0 {
		rtpPorts = append([]int(nil), fallbackRTP...)
	} else {
		sort.Ints(rtpPorts)
	}
	return ips, sipPorts, rtpPorts
}

func explicitSIPBindIPs(socks []procSocket, primaryIP string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range socks {
		if !commonSIPPorts[s.port] {
			continue
		}
		ip := s.ip
		if ip == "" || ip == "0.0.0.0" || ip == "::" {
			ip = primaryIP
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if len(out) == 0 && primaryIP != "" {
		out = []string{primaryIP}
	}
	sort.Strings(out)
	return out
}

func detectVoIPProcesses() []struct{ pid, name, role, cmdline string } {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []struct{ pid, name, role, cmdline string }
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(readSmallFile(filepath.Join("/proc", e.Name(), "comm"))))
		cmd := strings.ToLower(readSmallFile(filepath.Join("/proc", e.Name(), "cmdline")))
		for _, kw := range knownVoIPProcess {
			if comm == kw.key || strings.Contains(comm, kw.key) || strings.Contains(cmd, kw.key) {
				out = append(out, struct{ pid, name, role, cmdline string }{e.Name(), kw.name, kw.role, cmd})
				break
			}
		}
	}
	return out
}

func hasIPForwarding() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func hasExplicitSIPListen(udpPorts, tcpPorts []int) bool {
	for _, p := range udpPorts {
		if commonSIPPorts[p] {
			return true
		}
	}
	for _, p := range tcpPorts {
		if commonSIPPorts[p] {
			return true
		}
	}
	return false
}

func readSmallFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

// looksLikeSIP 快速检查 UDP 载荷是否具备 SIP 首行特征，用于自适应捕获非标准端口的 SIP 流量。
func looksLikeSIP(payload []byte) bool {
	if len(payload) < 8 {
		return false
	}
	for _, prefix := range [][]byte{
		[]byte("INVITE "), []byte("ACK "), []byte("BYE "), []byte("CANCEL "),
		[]byte("REGISTER "), []byte("OPTIONS "), []byte("SIP/2.0 "),
		[]byte("INFO "), []byte("UPDATE "), []byte("PRACK "),
		[]byte("REFER "), []byte("NOTIFY "), []byte("SUBSCRIBE "), []byte("MESSAGE "),
	} {
		if bytes.HasPrefix(payload, prefix) {
			return true
		}
	}
	return false
}

func uniqueSortedInts(in []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func samplePorts(in []int, maxN int) []int {
	if len(in) <= maxN {
		return in
	}
	return in[:maxN]
}

func joinInts(in []int, sep string) string {
	ss := make([]string, len(in))
	for i, v := range in {
		ss[i] = strconv.Itoa(v)
	}
	return strings.Join(ss, sep)
}

// ParseProcPortsHex 供测试校验十六进制端口解析逻辑。
func parseProcPortHex(s string) int {
	colon := strings.LastIndexByte(s, ':')
	if colon < 0 {
		return 0
	}
	b, err := hex.DecodeString(s[colon+1:])
	if err != nil || len(b) == 0 {
		return 0
	}
	v := 0
	for _, x := range b {
		v = (v << 8) | int(x)
	}
	return v
}
