package pcapring

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
)

func TestRingRotation(t *testing.T) {
	dir := t.TempDir()
	r, err := New(dir, 4096) // 每分片 2048 字节
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close() // Windows 下须关闭句柄，TempDir 才能清理
	pkt := make([]byte, 1500)
	// pcapgo v1.1.19 要求 CaptureLength == len(data) 且 <= Length，需显式填充
	ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(pkt), Length: len(pkt)}
	for i := 0; i < 20; i++ { // 20*1500 必然触发轮转
		if err := r.WritePacket(ci, pkt); err != nil {
			t.Fatal(err)
		}
	}
	files := r.Files()
	if len(files) == 0 {
		t.Fatal("无文件")
	}
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > 2048+1000 { // 头部+单包余量
			t.Errorf("%s 超限: %d", filepath.Base(f), fi.Size())
		}
	}
}
