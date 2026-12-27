//go:build linux && !cgo

package capture

import (
	"errors"

	"github.com/google/gopacket"
)

// 本文件覆盖 linux && cgo 的实现：CGO_ENABLED=0 交叉编译（如 server 最小
// 镜像构建）没有 libpcap，live 抓包不可用——server/agent 分离镜像里，
// server 二进制永远不该抓包；agent 二进制必须以 CGO 构建才支持 live。

// ErrReadTimeout 是 live 抓包读超时哨兵。无 libpcap 构建永不返回该错误。
var ErrReadTimeout = errors.New("read timeout")

// Open 在无 libpcap 的 linux 构建上不可用。
func Open(iface, bpf string) (gopacket.PacketDataSource, func() error, error) {
	return nil, nil, errors.New("live 抓包需要 CGO 构建（libpcap）：server 镜像请用 siptrace-server 二进制，抓包用 siptrace-agent")
}

// AutoDetectIface 在无 libpcap 的 linux 构建上返回不支持错误。
func AutoDetectIface() (string, error) {
	return "", errors.New("当前构建无 libpcap（请显式指定 iface 或使用 agent 镜像）")
}
