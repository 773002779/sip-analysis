//go:build !linux

package capture

import (
	"errors"

	"github.com/google/gopacket"
)

// ErrReadTimeout 是 live 抓包读超时哨兵。非 linux 构建无 live 抓包，
// 永不返回该错误，仅保证流水线的跨平台编译/测试可用。
var ErrReadTimeout = errors.New("read timeout")

// Open 在非 linux 构建上不可用（live 抓包依赖 libpcap/Npcap）。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	return nil, nil, errors.New("需要 libpcap/Npcap（当前构建不支持 live 抓包）")
}
