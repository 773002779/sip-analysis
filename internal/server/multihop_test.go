package server

// 多 hop 媒体段缺失端到端验收：同一通话 hop-1 在 kam1（kamailio，双向 RTP）
// 与 fs1（FreeSWITCH，仅正向 RTP）两个采集点被观测。收尾后应：
//   - 两个 hop 都有信令/媒体腿与流统计（正向流两侧各 10 包；反向流仅 kam1 10 包）；
//   - 反向流在 kam1 入库、在 fs1 缺失；
//   - 只报 R-HOP-02（媒体 hop 缺失）；两 hop 信令齐全不报 R-HOP-01；
//     同一信令在 kam1/fs1 各被采集一次属正常跨 hop 观测，不算重传（不报 R-SIG-03）；
//   - 单个 Call-ID 自成一组（group_id=hop-1）。

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/rtp"
	"siptrace/internal/sip"
	"siptrace/internal/store"
	"siptrace/internal/testutil"
)

// ingestPCAP 把一份 pcap 解析为信令行与按五元组聚合的跳流增量，交给 Runtime。
// SIP（5060 端口）逐包解析为 MsgRow；其余按 RTP 头喂入 rtp.Table，最后
// Drain 一次转为 HopStreamRow（与 agent 的增量上报同形状）。
func ingestPCAP(t *testing.T, rt *Runtime, agent, path string, now time.Time) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("打开 %s 失败: %v", path, err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("读取 %s 头失败: %v", path, err)
	}
	var msgs []store.MsgRow
	table := rtp.NewTable()
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("读取 %s 包失败: %v", path, err)
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		ipLayer := pkt.Layer(layers.LayerTypeIPv4)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if ipLayer == nil || udpLayer == nil {
			t.Fatalf("%s 存在非 IPv4/UDP 包", path)
		}
		ip := ipLayer.(*layers.IPv4)
		udp := udpLayer.(*layers.UDP)
		srcIP, dstIP := ip.SrcIP.String(), ip.DstIP.String()
		srcPort, dstPort := int(udp.SrcPort), int(udp.DstPort)

		if srcPort == 5060 || dstPort == 5060 {
			m, err := sip.Parse(udp.Payload)
			if err != nil {
				t.Fatalf("%s 的 SIP 包解析失败: %v", path, err)
			}
			msgs = append(msgs, store.MsgRow{
				CallID: m.CallID, SrcIP: srcIP, Ts: ci.Timestamp.UnixMilli(),
				Method: m.Method, Status: m.Status, IsRequest: m.IsRequest, Raw: m.Raw,
			})
			continue
		}
		if rtp.IsRTCP(udp.Payload) {
			continue
		}
		h, err := rtp.ParseHeader(udp.Payload)
		if err != nil {
			t.Fatalf("%s 的 RTP 包解析失败: %v", path, err)
		}
		table.Feed(srcIP, dstIP, srcPort, dstPort, h, ci.Timestamp)
	}

	drained := table.Drain()
	deltas := make([]store.HopStreamRow, 0, len(drained))
	for _, s := range drained {
		deltas = append(deltas, store.HopStreamRow{
			SrcIP: s.SrcIP, DstIP: s.DstIP, SrcPort: s.SrcPort, DstPort: s.DstPort,
			SSRC: s.SSRC, Packets: s.Packets, Lost: s.Lost, Reordered: s.Reordered,
			MaxJitter: s.MaxJitterMs, AvgJitter: s.AvgJitterMs,
			FirstTs: s.FirstTs, LastTs: s.LastTs,
		})
	}
	if err := rt.Ingest(agent, "default", "default", msgs, deltas, now); err != nil {
		t.Fatalf("ingest %s 失败: %v", agent, err)
	}
}

func TestMultiHopMediaSegmentMissing(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	dir := t.TempDir()
	aPath, bPath := testutil.WriteHopPCAPs(t, dir)

	now := time.Unix(2000, 0)
	ingestPCAP(t, rt, "kam1", aPath, now)
	ingestPCAP(t, rt, "fs1", bPath, now)
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}

	c, _, legs, streams, findings, err := st.CallFull("hop-1")
	if err != nil {
		t.Fatalf("读取通话详情失败: %v", err)
	}
	if c.GroupID != "hop-1" {
		t.Fatalf("group=%q，应为 hop-1", c.GroupID)
	}
	if len(legs) < 2 {
		t.Fatalf("应有两个 hop 的腿，got %d: %+v", len(legs), legs)
	}
	hops := map[string]bool{}
	for _, l := range legs {
		hops[l.Hop] = true
	}
	if !hops["kam1"] || !hops["fs1"] {
		t.Fatalf("腿缺 hop：%+v", legs)
	}
	if len(streams) == 0 {
		t.Fatal("流统计为空")
	}

	// 反向流（10.0.0.2:20000→10.0.0.1:16384）只在 kam1 侧出现；
	// 正向流（10.0.0.1:16384→10.0.0.2:20000）两侧都应存在。
	findStream := func(hop, srcIP string, srcPort int, dstIP string, dstPort int) *store.StreamRow {
		for i := range streams {
			s := &streams[i]
			if s.Hop == hop && s.SrcIP == srcIP && s.SrcPort == srcPort &&
				s.DstIP == dstIP && s.DstPort == dstPort {
				return s
			}
		}
		return nil
	}
	for _, hop := range []string{"kam1", "fs1"} {
		s := findStream(hop, "10.0.0.1", 16384, "10.0.0.2", 20000)
		if s == nil {
			t.Errorf("hop %s 缺少正向流：%+v", hop, streams)
			continue
		}
		if s.Packets != 10 {
			t.Errorf("hop %s 正向流包数=%d，应为 10", hop, s.Packets)
		}
	}
	rev := findStream("kam1", "10.0.0.2", 20000, "10.0.0.1", 16384)
	if rev == nil {
		t.Errorf("kam1 应持久化反向流：%+v", streams)
	} else {
		if rev.Packets != 10 {
			t.Errorf("kam1 反向流包数=%d，应为 10", rev.Packets)
		}
		if rev.SSRC != 0x22222222 {
			t.Errorf("kam1 反向流 SSRC=%#x，应为 0x22222222", rev.SSRC)
		}
	}
	if findStream("fs1", "10.0.0.2", 20000, "10.0.0.1", 16384) != nil {
		t.Errorf("fs1 不应出现反向流（镜像样本本就没抓）：%+v", streams)
	}

	var hop02 *store.FindingRow
	for i := range findings {
		if findings[i].RuleID == "R-HOP-02" {
			hop02 = &findings[i]
		}
		if findings[i].RuleID == "R-HOP-01" {
			t.Fatalf("两 hop 信令齐全不应报 R-HOP-01：%+v", findings[i])
		}
		if findings[i].RuleID == "R-SIG-03" {
			t.Fatalf("同一信令被两个 hop 各自采集不是重传，不应报 R-SIG-03：%+v", findings[i])
		}
	}
	if hop02 == nil {
		t.Fatalf("应报 R-HOP-02：%+v", findings)
	}
	if !strings.Contains(hop02.Text, "hop kam1 观测到") || !strings.Contains(hop02.Text, "hop fs1 未观测到") {
		t.Fatalf("R-HOP-02 文本应点名两端 hop：%s", hop02.Text)
	}
}
