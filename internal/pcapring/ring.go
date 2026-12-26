// Package pcapring 提供滚动 pcap 证据环：2 个分片文件轮转覆盖，
// 供流水线在检测到可疑通话时引用为离线证据。
package pcapring

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Ring 是滚动 pcap 证据环：2 个分片轮转覆盖。
type Ring struct {
	mu       sync.Mutex
	dir      string
	maxPer   int64
	linkType layers.LinkType
	idx      int // 当前分片下标 0/1
	f        *os.File
	w        *pcapgo.Writer
	curBytes int64
}

func New(dir string, maxBytes int64) (*Ring, error) {
	return NewWithLinkType(dir, maxBytes, layers.LinkTypeEthernet)
}

// NewWithLinkType 按指定链路类型（如 Ethernet 或 Linux "any" 的 LinkTypeLinuxSLL）创建证据环。
func NewWithLinkType(dir string, maxBytes int64, linkType layers.LinkType) (*Ring, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if linkType == 0 {
		linkType = layers.LinkTypeEthernet
	}
	r := &Ring{dir: dir, maxPer: maxBytes / 2, linkType: linkType}
	if err := r.openShard(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Ring) shardPath(i int) string {
	return filepath.Join(r.dir, fmt.Sprintf("ring-%d.pcap", i))
}

func (r *Ring) openShard() error {
	if r.f != nil { // 轮转前关闭旧分片句柄，避免长期运行句柄泄漏
		if err := r.f.Close(); err != nil {
			return err
		}
	}
	f, err := os.Create(r.shardPath(r.idx)) // 覆盖最旧分片
	if err != nil {
		return err
	}
	w := pcapgo.NewWriter(f)
	lt := r.linkType
	if lt == 0 {
		lt = layers.LinkTypeEthernet
	}
	if err := w.WriteFileHeader(65536, lt); err != nil {
		f.Close()
		return err
	}
	r.f, r.w = f, w
	r.curBytes = 24 // pcap 全局头大小
	return nil
}

// WritePacket 写一个包，超限自动切分片。
func (r *Ring) WritePacket(ci gopacket.CaptureInfo, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.curBytes+int64(len(data))+16 > r.maxPer {
		r.idx = (r.idx + 1) % 2
		if err := r.openShard(); err != nil {
			return err
		}
	}
	r.curBytes += int64(len(data)) + 16 // 包头 16 字节
	return r.w.WritePacket(ci, data)
}

// Files 返回当前两个分片（证据引用目标）。
func (r *Ring) Files() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return []string{r.shardPath(0), r.shardPath(1)}
}

// Close 关闭当前分片句柄（Windows 下文件打开时无法被删除，须调用后目录才可清理）。
func (r *Ring) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f, r.w = nil, nil
	return err
}
