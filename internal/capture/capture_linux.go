//go:build linux

package capture

import (
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// ErrReadTimeout 是 live 抓包在超时窗口内无包时返回的哨兵：
// 流水线把它当作非致命唤醒（仅用于周期性检查取消），而非读错误。
var ErrReadTimeout error = pcap.NextErrorTimeoutExpired

// Open 在 Linux 上打开 live 抓包句柄（BPF 内核态过滤）。
// 读超时固定 500ms：读循环无包时定期醒来，让流水线能观察 ctx 取消。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	h, err := pcap.OpenLive(iface, 65536, true, 500*time.Millisecond)
	if err != nil {
		return nil, nil, fmt.Errorf("打开网卡 %s 失败: %w", iface, err)
	}
	if err := h.SetBPFFilter(bpf); err != nil {
		h.Close()
		return nil, nil, fmt.Errorf("BPF 过滤器无效: %w", err)
	}
	return h, func() error { h.Close(); return nil }, nil
}
