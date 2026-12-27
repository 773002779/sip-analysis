//go:build linux && cgo

package capture

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type timedPacket struct {
	data []byte
	ci   gopacket.CaptureInfo
	err  error
}

// multiSource 把多个 libpcap 句柄聚合为单一 PacketDataSource（单主机多网卡场景）。
type multiSource struct {
	handles []*pcap.Handle
	ch      chan timedPacket
	once    sync.Once
}

func openMulti(ifaces []string, bpf string) (gopacket.PacketDataSource, func() error, error) {
	ms := &multiSource{ch: make(chan timedPacket, 256)}
	for _, name := range ifaces {
		h, err := pcap.OpenLive(name, 65536, true, 500*time.Millisecond)
		if err != nil {
			for _, opened := range ms.handles {
				opened.Close()
			}
			return nil, nil, fmt.Errorf("打开网卡 %s 失败: %w", name, err)
		}
		if err := h.SetBPFFilter(bpf); err != nil {
			h.Close()
			for _, opened := range ms.handles {
				opened.Close()
			}
			return nil, nil, fmt.Errorf("网卡 %s BPF 过滤器无效: %w", name, err)
		}
		ms.handles = append(ms.handles, h)
	}
	for _, h := range ms.handles {
		go func(handle *pcap.Handle) {
			for {
				data, ci, err := handle.ReadPacketData()
				if err == pcap.NextErrorTimeoutExpired {
					ms.ch <- timedPacket{err: ErrReadTimeout}
					continue
				}
				if err != nil {
					return
				}
				cp := make([]byte, len(data))
				copy(cp, data)
				ms.ch <- timedPacket{data: cp, ci: ci}
			}
		}(h)
	}
	closeFn := func() error {
		ms.once.Do(func() {
			for _, h := range ms.handles {
				h.Close()
			}
		})
		return nil
	}
	return ms, closeFn, nil
}

func (m *multiSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	p, ok := <-m.ch
	if !ok {
		return nil, gopacket.CaptureInfo{}, ErrReadTimeout
	}
	return p.data, p.ci, p.err
}

func (m *multiSource) LinkType() layers.LinkType {
	if len(m.handles) == 0 {
		return layers.LinkTypeEthernet
	}
	first := m.handles[0].LinkType()
	for _, h := range m.handles[1:] {
		if h.LinkType() != first {
			return layers.LinkTypeEthernet
		}
	}
	return first
}
