package testutil

// 验收资产生成器：生成 M1 静态验收用的 testdata/basic_call.pcap。
// 该文件随仓库提交；本测试在 CI 每次运行时重新生成并做整链校验
// （pcap 写出 → 回读解码 → SIP 解析 → 对话状态机），保证资产可复现且可用。
// 时间戳使用固定基准 + 固定步长，重跑生成字节级一致，不会弄脏 git 状态。

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/dialog"
	"siptrace/internal/sip"
)

// 一次完整成功通话（Call-ID acc-ok-1，From tag=a ↔ To tag=b）。
const (
	okInvite = "INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKok1inv\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	okRinging180 = "SIP/2.0 180 Ringing\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKok1inv\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>;tag=b\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	ok200Invite = "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKok1inv\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>;tag=b\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	okAck = "ACK sip:200@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKok1ack\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>;tag=b\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 1 ACK\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	okBye = "BYE sip:200@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKok1bye\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>;tag=b\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 2 BYE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	ok200Bye = "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKok1bye\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>;tag=b\r\n" +
		"Call-ID: acc-ok-1\r\n" +
		"CSeq: 2 BYE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
)

// 一次失败通话（Call-ID acc-fail-1，From tag=c → 404 Not Found，To tag=d）。
const (
	failInvite = "INVITE sip:300@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKfail1inv\r\n" +
		"From: <sip:100@10.0.0.1>;tag=c\r\n" +
		"To: <sip:300@10.0.0.2>\r\n" +
		"Call-ID: acc-fail-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"

	fail404 = "SIP/2.0 404 Not Found\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.2:5060;branch=z9hG4bKfail1inv\r\n" +
		"From: <sip:100@10.0.0.1>;tag=c\r\n" +
		"To: <sip:300@10.0.0.2>;tag=d\r\n" +
		"Call-ID: acc-fail-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
)

// acceptancePCAP 依序给出验收 pcap 的全部 UDP 包（成功通话 6 条 + 失败通话 2 条）。
// 时间戳固定基准 10ms 步长，保证生成结果字节级可复现。
func acceptancePCAP() []UDPPacket {
	base := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	caller := func(payload string, i int) UDPPacket {
		return UDPPacket{
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
			SrcPort: 5060, DstPort: 5060,
			Payload: []byte(payload),
			Ts:      base.Add(time.Duration(i) * 10 * time.Millisecond),
		}
	}
	callee := func(payload string, i int) UDPPacket {
		return UDPPacket{
			SrcIP: "10.0.0.2", DstIP: "10.0.0.1",
			SrcPort: 5060, DstPort: 5060,
			Payload: []byte(payload),
			Ts:      base.Add(time.Duration(i) * 10 * time.Millisecond),
		}
	}
	return []UDPPacket{
		caller(okInvite, 0),     // INVITE 10.0.0.1 → 10.0.0.2
		callee(okRinging180, 1), // 180 Ringing
		callee(ok200Invite, 2),  // 200 OK（对 INVITE）
		caller(okAck, 3),        // ACK
		caller(okBye, 4),        // BYE
		callee(ok200Bye, 5),     // 200 OK（对 BYE）
		caller(failInvite, 6),   // 第二路：INVITE（用户 300 不存在）
		callee(fail404, 7),      // 404 Not Found
	}
}

// repoRoot 从测试 cwd 向上找到含 go.mod 的目录（仓库根）。
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("未找到 go.mod（从 %s 向上）", dir)
		}
		dir = parent
	}
}

func TestGenerateAcceptancePCAP(t *testing.T) {
	root := repoRoot(t)
	outDir := filepath.Join(root, "testdata")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(outDir, "basic_call.pcap")

	pkts := acceptancePCAP()
	if err := WriteSIPPCAP(path, pkts); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() <= 0 {
		t.Fatalf("生成文件为空: %s", path)
	}

	// 整链校验：回读 pcap → 解码 UDP → SIP 解析 → 对话状态机。
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := dialog.NewTracker()
	base := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	n := 0
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("读取第 %d 个包失败: %v", n, err)
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			t.Fatalf("第 %d 个包无 UDP 层", n)
		}
		udp, _ := udpLayer.(*layers.UDP)
		if udp.SrcPort != 5060 || udp.DstPort != 5060 {
			t.Fatalf("第 %d 个包端口非 5060: %v→%v", n, udp.SrcPort, udp.DstPort)
		}
		if !ci.Timestamp.Equal(base.Add(time.Duration(n) * 10 * time.Millisecond)) {
			t.Errorf("第 %d 个包时间戳不符: %v", n, ci.Timestamp)
		}
		msg, err := sip.Parse(udp.Payload)
		if err != nil {
			t.Fatalf("第 %d 个包 SIP 解析失败: %v", n, err)
		}
		if tr.Feed(msg) == nil {
			t.Fatalf("第 %d 个包（%s）被状态机丢弃", n, msg.CallID)
		}
		n++
	}
	if n != len(pkts) {
		t.Fatalf("回读包数=%d，应为 %d", n, len(pkts))
	}

	ok := tr.CallByID("acc-ok-1")
	if ok == nil {
		t.Fatal("缺少成功通话 acc-ok-1")
	}
	if ok.State != dialog.StateEnded || ok.HasProblem {
		t.Errorf("acc-ok-1: State=%v HasProblem=%v，应为 ended/无问题", ok.State, ok.HasProblem)
	}
	if len(ok.Msgs) != 6 {
		t.Errorf("acc-ok-1 消息数=%d，应为 6", len(ok.Msgs))
	}
	fail := tr.CallByID("acc-fail-1")
	if fail == nil {
		t.Fatal("缺少失败通话 acc-fail-1")
	}
	if fail.State != dialog.StateEnded || !fail.HasProblem {
		t.Errorf("acc-fail-1: State=%v HasProblem=%v，应为 ended/有问题", fail.State, fail.HasProblem)
	}
	if len(fail.Msgs) != 2 {
		t.Errorf("acc-fail-1 消息数=%d，应为 2", len(fail.Msgs))
	}
}
