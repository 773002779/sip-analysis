package testutil

// 多 hop 验收资产生成器测试：hop A（kamailio 视角，双向 RTP）与
// hop B（FS 视角，仅正向 RTP）是同一通话 hop-1 的两个观测视图。
// 生成物 testdata/hop_a.pcap、testdata/hop_b.pcap 随仓库提交；测试每次
// 重新生成并回读校验，固定时间戳/序号保证字节级可复现，不弄脏工作树。

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/sip"
)

// hopAssetSummary 是回读一个 hop pcap 后的资产摘要。
type hopAssetSummary struct {
	SIPCount int
	RTPCount int
	Forward  int // 10.0.0.1:16384 → 10.0.0.2:20000
	Reverse  int // 10.0.0.2:20000 → 10.0.0.1:16384
	CallIDs  []string
}

// inspectHopPCAP 逐包回读 pcap：5060 端口按 SIP 解析并取 Call-ID，
// 其余按 RTP 五元组统计正/反向包数。
func inspectHopPCAP(t *testing.T, path string) hopAssetSummary {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var sum hopAssetSummary
	for {
		data, _, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", path, err)
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			t.Fatalf("%s 存在无 UDP 层的包", path)
		}
		udp := udpLayer.(*layers.UDP)
		if udp.SrcPort == 5060 || udp.DstPort == 5060 {
			sum.SIPCount++
			m, err := sip.Parse(udp.Payload)
			if err != nil {
				t.Fatalf("%s 第 %d 个 SIP 包解析失败: %v", path, sum.SIPCount, err)
			}
			sum.CallIDs = append(sum.CallIDs, m.CallID)
			continue
		}
		sum.RTPCount++
		switch {
		case int(udp.SrcPort) == 16384 && int(udp.DstPort) == 20000:
			sum.Forward++
		case int(udp.SrcPort) == 20000 && int(udp.DstPort) == 16384:
			sum.Reverse++
		}
	}
	return sum
}

// assertHopAsset 校验一个 hop pcap 的 SIP/RTP 内容。
func assertHopAsset(t *testing.T, name string, sum hopAssetSummary, wantRTP, wantReverse int) {
	t.Helper()
	if sum.SIPCount != 4 {
		t.Errorf("%s: SIP 条数=%d，应为 4", name, sum.SIPCount)
	}
	if sum.RTPCount != wantRTP {
		t.Errorf("%s: RTP 条数=%d，应为 %d", name, sum.RTPCount, wantRTP)
	}
	if sum.Forward != 10 {
		t.Errorf("%s: 正向 RTP=%d，应为 10", name, sum.Forward)
	}
	if sum.Reverse != wantReverse {
		t.Errorf("%s: 反向 RTP=%d，应为 %d", name, sum.Reverse, wantReverse)
	}
	if len(sum.CallIDs) != 4 {
		t.Fatalf("%s: Call-ID 样本数=%d，应为 4", name, len(sum.CallIDs))
	}
	for _, id := range sum.CallIDs {
		if id != "hop-1" {
			t.Errorf("%s: Call-ID=%q，应为 hop-1", name, id)
		}
	}
}

func TestWriteHopPCAPs(t *testing.T) {
	dir := t.TempDir()
	aPath, bPath := WriteHopPCAPs(t, dir)
	if filepath.Dir(aPath) != dir || filepath.Dir(bPath) != dir {
		t.Fatalf("输出目录不符: a=%s b=%s dir=%s", aPath, bPath, dir)
	}
	assertHopAsset(t, "hop_a", inspectHopPCAP(t, aPath), 20, 10)
	assertHopAsset(t, "hop_b", inspectHopPCAP(t, bPath), 10, 0)
}

// TestWriteHopPCAPsDeterministic 固定时间戳与 seq/ssrc：两次生成必须字节一致，
// 否则提交的 testdata 会在每次 go test 后变脏。
func TestWriteHopPCAPsDeterministic(t *testing.T) {
	a1, b1 := WriteHopPCAPs(t, t.TempDir())
	a2, b2 := WriteHopPCAPs(t, t.TempDir())
	for _, pair := range [][2]string{{a1, a2}, {b1, b2}} {
		x, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		y, err := os.ReadFile(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(x, y) {
			t.Fatalf("生成不确定：%s 与 %s 字节不一致", pair[0], pair[1])
		}
	}
}

// TestGenerateCommittedHopPCAPs 生成并校验仓库内提交的验收样本（M2 同模式）。
func TestGenerateCommittedHopPCAPs(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "testdata")
	aPath, bPath := WriteHopPCAPs(t, dir)
	if filepath.Base(aPath) != "hop_a.pcap" || filepath.Base(bPath) != "hop_b.pcap" {
		t.Fatalf("提交文件名不符: %s, %s", aPath, bPath)
	}
	assertHopAsset(t, "hop_a", inspectHopPCAP(t, aPath), 20, 10)
	assertHopAsset(t, "hop_b", inspectHopPCAP(t, bPath), 10, 0)
}
