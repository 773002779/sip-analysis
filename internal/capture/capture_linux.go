//go:build linux && cgo

package capture

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// pcapSource 包装 *pcap.Handle 以实现 LinkTypeSource。
type pcapSource struct {
	h *pcap.Handle
}

func (p *pcapSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return p.h.ReadPacketData()
}

func (p *pcapSource) LinkType() layers.LinkType {
	return p.h.LinkType()
}

// AutoDetectIface 自动选择当前主机/容器 netns 的主业务网卡：
//  1. 优先读取 /proc/net/route 找到默认路由（Destination=00000000）对应的网卡；
//  2. 若无默认路由（例如隔离容器 netns），选第一个状态 UP、非 loopback、非 docker0/br-/veth 虚拟网桥的网卡；
//  3. 兜底选任意非 loopback 的 UP 网卡。
func AutoDetectIface() (string, error) {
	if ifname := defaultRouteIface(); ifname != "" && ifname != "lo" {
		if _, err := net.InterfaceByName(ifname); err == nil {
			return ifname, nil
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("枚举网卡失败: %w", err)
	}
	var fallback string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		name := iface.Name
		if fallback == "" {
			fallback = name
		}
		if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "veth") {
			continue
		}
		if addrs, err := iface.Addrs(); err == nil && len(addrs) > 0 {
			return name, nil
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("未找到可用抓包网卡（请在配置中显式指定 iface）")
}

func defaultRouteIface() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[1] == "00000000" && fields[7] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

// ErrReadTimeout 是 live 抓包在超时窗口内无包时返回的哨兵：
// 流水线把它当作非致命唤醒（仅用于周期性检查取消），而非读错误。
var ErrReadTimeout error = pcap.NextErrorTimeoutExpired

// Open 在 Linux 上打开 live 抓包句柄（BPF 内核态过滤）。
// 支持单网卡（含 libpcap 伪网卡 "any" 抓取本机全部物理网卡/Docker 网桥），
// 也支持逗号分隔多网卡（如 "eth0,eth1"，通过 MultiSource 并发聚合读包）。
// 读超时固定 500ms：读循环无包时定期醒来，让流水线能观察 ctx 取消。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	parts := splitIfaces(iface)
	if len(parts) > 1 {
		return openMulti(parts, bpf)
	}
	name := iface
	if len(parts) == 1 {
		name = parts[0]
	}
	h, err := pcap.OpenLive(name, 65536, true, 500*time.Millisecond)
	if err != nil {
		return nil, nil, fmt.Errorf("打开网卡 %s 失败: %w", name, err)
	}
	if err := h.SetBPFFilter(bpf); err != nil {
		h.Close()
		return nil, nil, fmt.Errorf("BPF 过滤器无效: %w", err)
	}
	return &pcapSource{h: h}, func() error { h.Close(); return nil }, nil
}

func splitIfaces(spec string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(spec, ",") {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
