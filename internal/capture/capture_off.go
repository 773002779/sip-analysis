//go:build !linux

package capture

import (
	"errors"

	"github.com/google/gopacket"
)

// Open 在非 linux 构建上不可用（live 抓包依赖 libpcap/Npcap）。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	return nil, nil, errors.New("需要 libpcap/Npcap（当前构建不支持 live 抓包）")
}
