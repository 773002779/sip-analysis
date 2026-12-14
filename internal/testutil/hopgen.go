package testutil

// 多 hop 验收样本生成器：同一通话 hop-1 在两个采集点的观测视图。
//
//	hop A（kamailio 侧）：完整信令 + 双向 RTP（正向 10 包、反向 10 包）
//	hop B（FreeSWITCH 侧）：相同信令 + 仅正向 RTP（反向段未到达/未转发）
//
// 两个文件的时间戳与 RTP seq/ssrc 全部固定，重跑生成字节级一致。
// testdata/hop_a.pcap、testdata/hop_b.pcap 随仓库提交，由
// TestGenerateCommittedHopPCAPs 重新生成并回读校验（M2 basic_call.pcap 同模式）。

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const (
	hopCallID     = "hop-1"
	hopCallerIP   = "10.0.0.1"
	hopCalleeIP   = "10.0.0.2"
	hopOfferPort  = 16384
	hopAnswerPort = 20000

	hopForwardSSRC = 0x11111111
	hopReverseSSRC = 0x22222222
	hopForwardSeq  = 1000
	hopReverseSeq  = 2000
)

// hopBaseTime 是样本的固定时间基准（与 basic_call.pcap 同一日期，便于阅读）。
func hopBaseTime() time.Time {
	return time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
}

// hopSDPBody 构造会话级 c= 与单条 PCMA 媒体行。
func hopSDPBody(ip string, port int) string {
	return "v=0\r\n" +
		"o=- 1 1 IN IP4 " + ip + "\r\n" +
		"s=-\r\n" +
		"c=IN IP4 " + ip + "\r\n" +
		"t=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n"
}

// hopSIPMessage 在头部区后补 Content-Length 与消息体（body 为空时写 0）。
func hopSIPMessage(head, body string) string {
	return head + "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
}

// hopSIPMessages 返回两个 hop 完全相同的 4 条 SIP 消息原文。
func hopSIPMessages() (invite, okInvite, bye, okBye string) {
	invite = hopSIPMessage("INVITE sip:200@10.0.0.2 SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKhop1inv\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:100@10.0.0.1>;tag=hopa\r\n"+
		"To: <sip:200@10.0.0.2>\r\n"+
		"Call-ID: "+hopCallID+"\r\n"+
		"CSeq: 1 INVITE\r\n"+
		"Contact: <sip:100@10.0.0.1:5060>\r\n"+
		"Content-Type: application/sdp\r\n", hopSDPBody(hopCallerIP, hopOfferPort))
	okInvite = hopSIPMessage("SIP/2.0 200 OK\r\n"+
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKhop1inv\r\n"+
		"From: <sip:100@10.0.0.1>;tag=hopa\r\n"+
		"To: <sip:200@10.0.0.2>;tag=hopb\r\n"+
		"Call-ID: "+hopCallID+"\r\n"+
		"CSeq: 1 INVITE\r\n"+
		"Contact: <sip:200@10.0.0.2:5060>\r\n"+
		"Content-Type: application/sdp\r\n", hopSDPBody(hopCalleeIP, hopAnswerPort))
	bye = hopSIPMessage("BYE sip:200@10.0.0.2 SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKhop1bye\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:100@10.0.0.1>;tag=hopa\r\n"+
		"To: <sip:200@10.0.0.2>;tag=hopb\r\n"+
		"Call-ID: "+hopCallID+"\r\n"+
		"CSeq: 2 BYE\r\n", "")
	okBye = hopSIPMessage("SIP/2.0 200 OK\r\n"+
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKhop1bye\r\n"+
		"From: <sip:100@10.0.0.1>;tag=hopa\r\n"+
		"To: <sip:200@10.0.0.2>;tag=hopb\r\n"+
		"Call-ID: "+hopCallID+"\r\n"+
		"CSeq: 2 BYE\r\n", "")
	return invite, okInvite, bye, okBye
}

// hopRTPPayload 构造 12 字节 RTP 头 + 160 字节 PCMA 净荷（20ms@8kHz）。
func hopRTPPayload(seq uint16, rtpTS uint32, ssrc uint32) []byte {
	p := make([]byte, 12+160)
	p[0] = 0x80 // V=2
	p[1] = 8    // PT=8 PCMA
	binary.BigEndian.PutUint16(p[2:4], seq)
	binary.BigEndian.PutUint32(p[4:8], rtpTS)
	binary.BigEndian.PutUint32(p[8:12], ssrc)
	return p
}

// hopPackets 构造一个 hop 视图的完整包序列（按时间升序）。
// includeReverse=false 时省略反向 RTP——模拟反向媒体段在另一采集点缺失。
func hopPackets(includeReverse bool) []UDPPacket {
	base := hopBaseTime()
	invite, okInvite, bye, okBye := hopSIPMessages()
	const (
		ms     = time.Millisecond
		rtpGap = 20 * ms
	)
	pkts := []UDPPacket{
		{SrcIP: hopCallerIP, DstIP: hopCalleeIP, SrcPort: 5060, DstPort: 5060,
			Payload: []byte(invite), Ts: base},
		{SrcIP: hopCalleeIP, DstIP: hopCallerIP, SrcPort: 5060, DstPort: 5060,
			Payload: []byte(okInvite), Ts: base.Add(20 * ms)},
	}
	// 媒体从 200 OK 之后 80ms 开始，每 20ms 一包；正反向同刻发送。
	start := base.Add(100 * ms)
	for i := 0; i < 10; i++ {
		ts := start.Add(time.Duration(i) * rtpGap)
		pkts = append(pkts, UDPPacket{
			SrcIP: hopCallerIP, DstIP: hopCalleeIP,
			SrcPort: hopOfferPort, DstPort: hopAnswerPort,
			Payload: hopRTPPayload(uint16(hopForwardSeq+i), uint32(i*160), hopForwardSSRC),
			Ts:      ts,
		})
		if includeReverse {
			pkts = append(pkts, UDPPacket{
				SrcIP: hopCalleeIP, DstIP: hopCallerIP,
				SrcPort: hopAnswerPort, DstPort: hopOfferPort,
				Payload: hopRTPPayload(uint16(hopReverseSeq+i), uint32(i*160), hopReverseSSRC),
				Ts:      ts,
			})
		}
	}
	pkts = append(pkts,
		UDPPacket{SrcIP: hopCallerIP, DstIP: hopCalleeIP, SrcPort: 5060, DstPort: 5060,
			Payload: []byte(bye), Ts: base.Add(2000 * ms)},
		UDPPacket{SrcIP: hopCalleeIP, DstIP: hopCallerIP, SrcPort: 5060, DstPort: 5060,
			Payload: []byte(okBye), Ts: base.Add(2020 * ms)},
	)
	return pkts
}

// WriteHopPCAPs 生成同一通话的两个 hop 观测样本到 dir：
// hop_a.pcap（双向 RTP）与 hop_b.pcap（仅正向 RTP）。
// 写失败直接 t.Fatalf——测试资产不可用应当立即中止。
func WriteHopPCAPs(t testing.TB, dir string) (aPath, bPath string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建样本目录失败: %v", err)
	}
	aPath = filepath.Join(dir, "hop_a.pcap")
	bPath = filepath.Join(dir, "hop_b.pcap")
	if err := writeUDP(aPath, hopPackets(true)); err != nil {
		t.Fatalf("写 %s 失败: %v", aPath, err)
	}
	if err := writeUDP(bPath, hopPackets(false)); err != nil {
		t.Fatalf("写 %s 失败: %v", bPath, err)
	}
	return aPath, bPath
}
