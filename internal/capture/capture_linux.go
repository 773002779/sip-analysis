//go:build linux

package capture

import (
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// Open 在 Linux 上打开 live 抓包句柄（BPF 内核态过滤）。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	h, err := pcap.OpenLive(iface, 65536, true, pcap.BlockForever)
	if err != nil {
		return nil, nil, fmt.Errorf("打开网卡 %s 失败: %w", iface, err)
	}
	if err := h.SetBPFFilter(bpf); err != nil {
		h.Close()
		return nil, nil, fmt.Errorf("BPF 过滤器无效: %w", err)
	}
	return h, func() error { h.Close(); return nil }, nil
}
