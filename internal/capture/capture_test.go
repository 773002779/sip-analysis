package capture

import (
	"runtime"
	"strings"
	"testing"
)

func TestBPFIncludesSIPAndRTPRange(t *testing.T) {
	if !strings.Contains(BPFSIPRTP, "port 5060") {
		t.Errorf("BPF 缺 SIP 端口: %s", BPFSIPRTP)
	}
	if !strings.Contains(BPFSIPRTP, "portrange") {
		t.Errorf("BPF 缺 RTP 端口范围: %s", BPFSIPRTP)
	}
}

func TestOpenUnsupportedOnWindows(t *testing.T) {
	// 在非 linux 构建上 Open 应返回中文错误
	if runtime.GOOS == "linux" {
		t.Skip("linux 构建走真实 libpcap 分支，跳过 off 分支测试")
	}
	_, _, err := Open("eth0", BPFSIPRTP)
	if err == nil {
		t.Fatal("非 linux 构建应报错")
	}
	if !strings.Contains(err.Error(), "libpcap") {
		t.Errorf("错误信息应说明需要 libpcap: %v", err)
	}
}
