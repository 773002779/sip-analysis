package server

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

// 单 hop 全流程：INVITE(SDP)→200(SDP)→双向 RTP→BYE/200，
// 空闲收尾后：通话入库、腿/流按 hop 入库、无 R-MEDIA-04、二次收尾幂等。
func TestFinalizeSingleHop(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{
		{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("c1", "10.0.0.1", 16384)},
		{CallID: "c1", Ts: 200, Status: "200 OK", Raw: okWithSDP("c1", "10.0.0.2", 20000)},
		{CallID: "c1", Ts: 300, Method: "BYE", IsRequest: true, Raw: byeMsg("c1")},
		{CallID: "c1", Ts: 350, Status: "200 OK", Raw: okMsg("c1")},
	}
	deltas := []store.HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 1, Packets: 100, FirstTs: 120, LastTs: 340},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, SSRC: 2, Packets: 100, FirstTs: 130, LastTs: 340},
	}
	if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 0 {
		t.Fatalf("收尾后脏表应清空：%v", got)
	}
	c, ml, legs, streams, findings, err := st.CallFull("c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "ended" || len(ml) != 4 {
		t.Fatalf("call=%+v msgs=%d", c, len(ml))
	}
	if len(legs) == 0 || legs[0].Hop != "kam1" {
		t.Fatalf("legs=%+v", legs)
	}
	if len(streams) != 2 || streams[0].Hop != "kam1" {
		t.Fatalf("streams=%+v", streams)
	}
	for _, f := range findings {
		if f.RuleID == "R-MEDIA-04" {
			t.Fatalf("有双向流不应报无媒体：%+v", f)
		}
	}
	// 幂等：再次收尾不应重复行，结论内容（规则 ID + 证据）必须完全一致
	if err := rt.FinalizeNow("c1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, streams2, findings2, _ := st.CallFull("c1")
	if len(streams2) != 2 {
		t.Fatalf("二次收尾应幂等：streams=%d", len(streams2))
	}
	if got, want := findingSnapshot(findings2), findingSnapshot(findings); !slices.Equal(got, want) {
		t.Fatalf("二次收尾结论内容不一致：\n got=%v\nwant=%v", got, want)
	}
}

// B2BUA：两条 leg 的 From/To 互换且不同 hop、时间相邻 → 同一 group_id。
func TestFinalizeB2BUAGroup(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	a := []store.MsgRow{
		{CallID: "a1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		{CallID: "a1", Ts: 300, Method: "BYE", IsRequest: true, Raw: byeFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	b := []store.MsgRow{
		{CallID: "b1", Ts: 150, Method: "INVITE", IsRequest: true, Raw: inviteFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
		{CallID: "b1", Ts: 350, Method: "BYE", IsRequest: true, Raw: byeFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
	}
	if err := rt.Ingest("kam1", "default", "default", a, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("fs1", "default", "default", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ca, _, _, _, _, _ := st.CallFull("a1")
	cb, _, _, _, _, _ := st.CallFull("b1")
	if ca.GroupID == "" || ca.GroupID != cb.GroupID {
		t.Fatalf("A/B 腿应同组：a=%q b=%q", ca.GroupID, cb.GroupID)
	}
	if ca.GroupID != "a1" {
		t.Fatalf("组 ID 应取组内字典序最小的通话，got %q", ca.GroupID)
	}
}

// TestFinalizeSDPOfferAddrFromFirstSDP G2：offer 不在 INVITE、只在 200 OK 时，
// 收尾的 SDPOfferAddr 必须取“首个 SDP（请求或响应）”，与 pipeline.onSDP 一致。
func TestFinalizeSDPOfferAddrFromFirstSDP(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{
		// INVITE 不带 SDP，信令源 IP 与后续 SDP 声明地址不同。
		{CallID: "g2", Ts: 100, Method: "INVITE", IsRequest: true, SrcIP: "192.168.1.5",
			Raw: inviteFrom("g2", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		// 首个 SDP 在 200 OK 中到达。
		{CallID: "g2", Ts: 200, Status: "200 OK", SrcIP: "10.0.0.2",
			Raw: okWithSDP("g2", "10.0.0.2", 20000)},
	}
	if err := rt.Ingest("kam1", "default", "default", msgs, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("g2"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, findings, err := st.CallFull("g2")
	if err != nil {
		t.Fatal(err)
	}
	var nat *store.FindingRow
	for i := range findings {
		if findings[i].RuleID == "R-NAT-01" {
			nat = &findings[i]
		}
	}
	if nat == nil {
		t.Fatalf("首个 SDP 在 200 OK 时应以 10.0.0.2 为 offer 地址触发 R-NAT-01：%+v", findings)
	}
	if !strings.Contains(nat.Text, "10.0.0.2") {
		t.Fatalf("R-NAT-01 应引用 200 OK 的 SDP 地址 10.0.0.2，got %q", nat.Text)
	}
}

// TestFinalizePerHopSDPGuardsIndependent G3：同一 INVITE+SDP 在 hop A 先被观测，
// hop B 随后也观测到自己的 INVITE+SDP 与 200+SDP；hop A 的重传不得让 hop B
// 丢掉 offer——每个 hop 的 SDP 守卫独立。
func TestFinalizePerHopSDPGuardsIndependent(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	invite := inviteWithSDP("h1", "10.0.0.1", 16384)
	hopA := []store.MsgRow{
		{CallID: "h1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: invite},
		{CallID: "h1", Ts: 150, Method: "INVITE", IsRequest: true, Raw: invite}, // 重传
	}
	hopB := []store.MsgRow{
		{CallID: "h1", Ts: 105, Method: "INVITE", IsRequest: true, Raw: invite},
		{CallID: "h1", Ts: 200, Status: "200 OK", Raw: okWithSDP("h1", "10.0.0.2", 20000)},
	}
	if err := rt.Ingest("kam1", "default", "default", hopA, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("fs1", "default", "default", hopB, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("h1"); err != nil {
		t.Fatal(err)
	}
	_, _, legs, _, _, err := st.CallFull("h1")
	if err != nil {
		t.Fatal(err)
	}
	byHop := map[string]store.LegRow{}
	for _, l := range legs {
		if l.LocalEP == l.RemoteEP {
			t.Fatalf("hop %s 腿自指：%q == %q", l.Hop, l.LocalEP, l.RemoteEP)
		}
		byHop[l.Hop] = l
	}
	a, okA := byHop["kam1"]
	b, okB := byHop["fs1"]
	if !okA || !okB {
		t.Fatalf("两个 hop 都应各有腿：%+v", legs)
	}
	// A 只观测到请求 SDP，answer 未到：offer 端点正确、answer 为空。
	if a.LocalEP != "10.0.0.1:16384" || a.RemoteEP != "" {
		t.Fatalf("hop A 腿=%+v 应为 offer 10.0.0.1:16384 / answer 空", a)
	}
	// B 的 INVITE 必须注册为自己的 offer（A 先见不共享守卫），200 为 answer。
	if b.LocalEP != "10.0.0.1:16384" || b.RemoteEP != "10.0.0.2:20000" {
		t.Fatalf("hop B 腿=%+v 应为 offer 10.0.0.1:16384 / answer 10.0.0.2:20000", b)
	}
}

func inviteWithSDP(callID, ip string, port int) string {
	return "INVITE sip:200@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP " + ip + ":5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n" + sdpBody(ip, port)
}

func okWithSDP(callID, ip string, port int) string {
	return "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n" + sdpBody(ip, port)
}

func sdpBody(ip string, port int) string {
	return "v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
}

func byeMsg(callID string) string {
	return "BYE sip:200@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID + "\r\nCSeq: 2 BYE\r\n\r\n"
}

func okMsg(callID string) string {
	return "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID + "\r\nCSeq: 2 BYE\r\n\r\n"
}

// inviteFrom 构造任意 From/To 的 INVITE（B2BUA 腿构造用）。
func inviteFrom(callID, from, to string) string {
	return "INVITE " + to + " SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <" + from + ">;tag=a\r\nTo: <" + to + ">\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\n\r\n"
}

// byeFrom 构造任意 From/To 的 BYE（B2BUA 腿构造用）。
func byeFrom(callID, from, to string) string {
	return "BYE " + to + " SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <" + from + ">;tag=a\r\nTo: <" + to + ">;tag=b\r\nCall-ID: " + callID +
		"\r\nCSeq: 2 BYE\r\n\r\n"
}

// findingSnapshot 把结论压缩为可比较的（规则 ID, 证据）序列（幂等断言用）。
func findingSnapshot(fs []store.FindingRow) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID+"|"+f.EvidenceJSON)
	}
	return out
}

// TestFinalizeRetransmittedInviteSDP F1 回归：200 前到达的重传 INVITE+SDP 不得
// 被收尾引擎当作 answer。期望两条腿端点互不相等、正反两向流均入库、无 R-MEDIA-04。
func TestFinalizeRetransmittedInviteSDP(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	invite := inviteWithSDP("r1", "10.0.0.1", 16384)
	msgs := []store.MsgRow{
		{CallID: "r1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: invite},
		// 重传：ts 不同（真实 SIP 重传），raw 相同，必须忽略其 SDP。
		{CallID: "r1", Ts: 150, Method: "INVITE", IsRequest: true, Raw: invite},
		{CallID: "r1", Ts: 200, Status: "200 OK", Raw: okWithSDP("r1", "10.0.0.2", 20000)},
	}
	deltas := []store.HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 1, Packets: 100, FirstTs: 120, LastTs: 340},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, SSRC: 2, Packets: 100, FirstTs: 130, LastTs: 340},
	}
	if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("r1"); err != nil {
		t.Fatal(err)
	}
	c, _, legs, streams, findings, err := st.CallFull("r1")
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "answered" {
		t.Fatalf("200 后应 answered（无 BYE），got %q", c.State)
	}
	if len(legs) != 2 {
		t.Fatalf("legs=%+v 应含正反两向共 2 条", legs)
	}
	dirs := map[string]bool{}
	for _, l := range legs {
		if l.LocalEP == l.RemoteEP {
			t.Fatalf("腿自指：%q == %q（重传被当成 answer）", l.LocalEP, l.RemoteEP)
		}
		dirs[l.Direction] = true
	}
	if !dirs["forward"] || !dirs["reverse"] {
		t.Fatalf("两个方向都应入库：%+v", legs)
	}
	if len(streams) != 2 {
		t.Fatalf("streams=%+v 应含正反两向共 2 条", streams)
	}
	for _, f := range findings {
		if f.RuleID == "R-MEDIA-04" {
			t.Fatalf("媒体已建立，不应报 R-MEDIA-04：%+v", findings)
		}
	}
}

// TestFinalizeMedia04Answered F1：R-MEDIA-04 断言不依赖通话结束态。
// 已应答（无 BYE）有流 → 不报；已应答无流 → 报严重。
func TestFinalizeMedia04Answered(t *testing.T) {
	t.Run("有流不报", func(t *testing.T) {
		st := openTestStore(t)
		rt := NewRuntime(st, testServerConfig())
		now := time.Unix(1000, 0)
		msgs := []store.MsgRow{
			{CallID: "m1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("m1", "10.0.0.1", 16384)},
			{CallID: "m1", Ts: 200, Status: "200 OK", Raw: okWithSDP("m1", "10.0.0.2", 20000)},
		}
		deltas := []store.HopStreamRow{
			{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 1, Packets: 10, FirstTs: 220, LastTs: 300},
			{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, SSRC: 2, Packets: 10, FirstTs: 220, LastTs: 300},
		}
		if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now); err != nil {
			t.Fatal(err)
		}
		if err := rt.FinalizeNow("m1"); err != nil {
			t.Fatal(err)
		}
		c, _, _, streams, findings, err := st.CallFull("m1")
		if err != nil {
			t.Fatal(err)
		}
		if c.State != "answered" || len(streams) != 2 {
			t.Fatalf("call=%+v streams=%d", c, len(streams))
		}
		for _, f := range findings {
			if f.RuleID == "R-MEDIA-04" {
				t.Fatalf("有流不应报 R-MEDIA-04：%+v", findings)
			}
		}
	})
	t.Run("无流报", func(t *testing.T) {
		st := openTestStore(t)
		rt := NewRuntime(st, testServerConfig())
		now := time.Unix(1000, 0)
		msgs := []store.MsgRow{
			{CallID: "m2", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("m2", "10.0.0.1", 16384)},
			{CallID: "m2", Ts: 200, Status: "200 OK", Raw: okWithSDP("m2", "10.0.0.2", 20000)},
		}
		if err := rt.Ingest("kam1", "default", "default", msgs, nil, now); err != nil {
			t.Fatal(err)
		}
		if err := rt.FinalizeNow("m2"); err != nil {
			t.Fatal(err)
		}
		c, _, legs, streams, findings, err := st.CallFull("m2")
		if err != nil {
			t.Fatal(err)
		}
		if c.State != "answered" || len(legs) == 0 || len(streams) != 0 {
			t.Fatalf("call=%+v legs=%d streams=%d", c, len(legs), len(streams))
		}
		var hit *store.FindingRow
		for i := range findings {
			if findings[i].RuleID == "R-MEDIA-04" {
				hit = &findings[i]
			}
		}
		if hit == nil {
			t.Fatalf("已应答无流应报 R-MEDIA-04：%+v", findings)
		}
		if hit.Severity != "严重" {
			t.Fatalf("R-MEDIA-04 应为严重，got %q", hit.Severity)
		}
	})
}

// TestFinalizeReadFailurePropagates I1：hop 流统计读取失败必须向上传播，
// 不得吞成空列表（否则规则会基于虚假“无媒体”产出假的 R-HOP-02/R-MEDIA-04）。
// 用关闭的库制造读错误，并验证 Sweep 保留脏标记待重试。
func TestFinalizeReadFailurePropagates(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("c1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")}}
	if err := rt.Ingest("kam1", "default", "default", msgs, nil, now); err != nil {
		t.Fatal(err)
	}
	st.Close() // 之后所有读库操作失败

	if _, err := hopStatsOf(st, "default", "default", "kam1"); err == nil {
		t.Fatal("hopStatsOf 读失败应返回错误，不得吞掉并返回 nil")
	}
	if _, err := rt.buildViews("c1"); err == nil {
		t.Fatal("buildViews 读失败应返回错误")
	}
	if err := rt.FinalizeNow("c1"); err == nil {
		t.Fatal("FinalizeNow 读失败应返回错误")
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatalf("Sweep 应吞掉单通话收尾错误并继续：%v", err)
	}
	if got := rt.Dirty(); len(got) != 1 || got[0] != "c1" {
		t.Fatalf("读失败应保留脏标记待重试：%v", got)
	}
}

// TestSweepKeepsDirtyWhenFinalizeFails F7：收尾失败不得从脏表移除，待下轮重试。
func TestSweepKeepsDirtyWhenFinalizeFails(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("c1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")}}
	if err := rt.Ingest("kam1", "default", "default", msgs, nil, now); err != nil {
		t.Fatal(err)
	}
	st.Close() // 制造收尾失败（读库报错）
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatalf("Sweep 应吞掉单通话收尾错误并继续：%v", err)
	}
	if got := rt.Dirty(); len(got) != 1 || got[0] != "c1" {
		t.Fatalf("收尾失败应保留脏标记：%v", got)
	}
}

// TestFinalizeAllAndMetrics F7：FinalizeAll 处理全部脏通话并清空；指标反映脏表大小。
func TestFinalizeAllAndMetrics(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	a := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("c1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")}}
	b := []store.MsgRow{{CallID: "c2", Ts: 200, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("c2", "sip:300@10.0.0.3", "sip:400@10.0.0.4")}}
	if err := rt.Ingest("kam1", "default", "default", a, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kam1", "default", "default", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if got := rt.MetricsActiveGroups(); got != 2 {
		t.Fatalf("MetricsActiveGroups=%d 应 2", got)
	}
	if err := rt.FinalizeAll(now); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 0 {
		t.Fatalf("FinalizeAll 后脏表应清空：%v", got)
	}
	if got := rt.MetricsActiveGroups(); got != 0 {
		t.Fatalf("MetricsActiveGroups=%d 应 0", got)
	}
	for _, id := range []string{"c1", "c2"} {
		c, _, _, _, _, err := st.CallFull(id)
		if err != nil {
			t.Fatalf("通话 %s 应已收尾入库：%v", id, err)
		}
		if c.CallID != id {
			t.Fatalf("call_id=%q 应为 %q", c.CallID, id)
		}
	}
}

// TestFinalizeIdempotentFindingContent F7：两次收尾的结论内容（规则 ID + 证据）
// 必须完全一致，而不仅是条数相同。
func TestFinalizeIdempotentFindingContent(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{
		{CallID: "f1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("f1", "10.0.0.1", 16384)},
		{CallID: "f1", Ts: 200, Status: "200 OK", Raw: okWithSDP("f1", "10.0.0.2", 20000)},
	}
	// 仅正向有流 → R-MEDIA-03（严重）稳定命中，作为内容比较锚点。
	deltas := []store.HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 1, Packets: 10, FirstTs: 220, LastTs: 300},
	}
	if err := rt.Ingest("kam1", "default", "default", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("f1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, first, err := st.CallFull("f1")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) == 0 {
		t.Fatal("单向流应至少命中 R-MEDIA-03")
	}
	if err := rt.FinalizeNow("f1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, second, err := st.CallFull("f1")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := findingSnapshot(second), findingSnapshot(first); !slices.Equal(got, want) {
		t.Fatalf("二次收尾结论内容不一致：\n got=%v\nwant=%v", got, want)
	}
}

// TestFinalizeLegacyEmptyHop F7：M2 旧行 hop="" 被 buildViews 跳过（无腿/流视图），
// 但合并不 panic 且仍完成通话收尾（状态/信令落库）。
func TestFinalizeLegacyEmptyHop(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	msgs := []store.MsgRow{
		{CallID: "l1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("l1", "10.0.0.1", 16384)},
		{CallID: "l1", Ts: 200, Status: "200 OK", Raw: okWithSDP("l1", "10.0.0.2", 20000)},
	}
	if err := st.SaveMsgs(msgs); err != nil { // 以 hop="" 写入，模拟 M2 旧数据
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("l1"); err != nil {
		t.Fatalf("空 hop 数据不应收尾失败：%v", err)
	}
	c, ml, legs, streams, _, err := st.CallFull("l1")
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "answered" || len(ml) != 2 {
		t.Fatalf("合并不完整：call=%+v msgs=%d", c, len(ml))
	}
	if len(legs) != 0 || len(streams) != 0 {
		t.Fatalf("空 hop 不应产生按 hop 的腿/流（buildViews 跳过）：legs=%+v streams=%+v", legs, streams)
	}
}

// TestHopViewsSameHopAndSorted F5：同一 hop 上的两个成员各产生一条 HopView，
// FinalizeNow 的排序按 (Hop, Call.CallID) 确定。
func TestHopViewsSameHopAndSorted(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	m1 := []store.MsgRow{{CallID: "m1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("m1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")}}
	m2 := []store.MsgRow{{CallID: "m2", Ts: 200, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("m2", "sip:300@10.0.0.3", "sip:400@10.0.0.4")}}
	if err := rt.Ingest("kam1", "default", "default", m1, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kam1", "default", "default", m2, nil, now); err != nil {
		t.Fatal(err)
	}
	v1, err := rt.buildViews("m1")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := rt.buildViews("m2")
	if err != nil {
		t.Fatal(err)
	}
	views := append(toHopViews(v1), toHopViews(v2)...)
	if len(views) != 2 || views[0].Hop != "kam1" || views[1].Hop != "kam1" {
		t.Fatalf("同 hop 两成员应产生两条同 hop 视图：%+v", views)
	}
	if views[0].Call.CallID == views[1].Call.CallID {
		t.Fatalf("两条视图应属于不同成员：%+v", views)
	}

	// 逆序输入 + 同 hop 不同 CallID：排序结果确定（Hop 升序，再 CallID 升序）。
	in := []rules.HopView{
		{Hop: "b", Call: &dialog.Call{CallID: "z"}},
		{Hop: "a", Call: &dialog.Call{CallID: "z"}},
		{Hop: "a", Call: &dialog.Call{CallID: "c"}},
	}
	sortHopViews(in)
	got := make([]string, len(in))
	for i, v := range in {
		got[i] = v.Hop + "/" + v.Call.CallID
	}
	want := []string{"a/c", "a/z", "b/z"}
	if !slices.Equal(got, want) {
		t.Fatalf("排序=%v 应 %v", got, want)
	}
}

// TestCorrelateKeepsExistingGroupWhenPeerMissing F2：种子已有非自身组映射，
// 新鲜候选集只有单例（对端不在窗口）时，回落不得把种子写成自成一组的单例。
func TestCorrelateKeepsExistingGroupWhenPeerMissing(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	s1 := []store.MsgRow{{CallID: "s1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("s1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")}}
	s2 := []store.MsgRow{{CallID: "s2", Ts: 150, Method: "INVITE", IsRequest: true,
		Raw: inviteFrom("s2", "sip:900@10.0.0.9", "sip:800@10.0.0.8")}}
	if err := rt.Ingest("kam1", "default", "default", s1, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kam1", "default", "default", s2, nil, now); err != nil {
		t.Fatal(err)
	}
	// 既有映射：s1 属于 g1（g1 的其它成员行不存在，模拟候选集只覆盖局部）。
	if err := st.SaveGroups(map[string]string{"s1": "g1"}); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("s1"); err != nil {
		t.Fatal(err)
	}
	gid, _, err := st.GroupOf("s1")
	if err != nil {
		t.Fatal(err)
	}
	if gid != "g1" {
		t.Fatalf("已分组种子被降级：gid=%q 应 g1", gid)
	}
}

// TestFinalizeKeepsExistingGroupOutsideWindow F3：收尾种子时把既有组成员并入
// 候选集（即使对端超出 ±窗口），组 ID 规范化为组内字典序最小成员。
func TestFinalizeKeepsExistingGroupOutsideWindow(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	// b1 起始更早（窗口内），a1 晚 9.9s（窗口外）；字典序 a1 < b1。
	b := []store.MsgRow{
		{CallID: "b1", Ts: 100, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
		{CallID: "b1", Ts: 300, Method: "BYE", IsRequest: true,
			Raw: byeFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
	}
	a := []store.MsgRow{
		{CallID: "a1", Ts: 10000, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		{CallID: "a1", Ts: 10300, Method: "BYE", IsRequest: true,
			Raw: byeFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	if err := rt.Ingest("kam1", "default", "default", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("fs1", "default", "default", a, nil, now); err != nil {
		t.Fatal(err)
	}
	// 旧组 ID 取最早起始的 b1，规范组 ID 应为 a1。
	if err := st.SaveGroups(map[string]string{"b1": "b1", "a1": "b1"}); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("b1"); err != nil {
		t.Fatal(err)
	}
	gid, members, err := st.GroupOf("b1")
	if err != nil {
		t.Fatal(err)
	}
	if gid != "a1" {
		t.Fatalf("组 ID 应规范化为字典序最小 a1，got %q", gid)
	}
	if !slices.Equal(members, []string{"a1", "b1"}) {
		t.Fatalf("窗口外成员不得丢失：members=%v", members)
	}
	ca, _, _, _, _, err := st.CallFull("a1")
	if err != nil {
		t.Fatal(err)
	}
	cb, _, _, _, _, err := st.CallFull("b1")
	if err != nil {
		t.Fatal(err)
	}
	if ca.GroupID != "a1" || cb.GroupID != "a1" {
		t.Fatalf("两成员 calls.group_id 都应 a1：a=%q b=%q", ca.GroupID, cb.GroupID)
	}
}

// TestFinalizeTenantGroupIsolation 双租户端到端：两租户各自的 agent 同名
// （都是 kamailio）、通话落在相同时间窗且 From/To 互换（同租户下必合组的
// B2BUA 形态），收尾后不得跨租户合组（GroupOf 只含本租户成员），通话行
// 的 project/env 也要落对租户。
func TestFinalizeTenantGroupIsolation(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	a := []store.MsgRow{
		{CallID: "a1", Ts: 100, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		{CallID: "a1", Ts: 300, Method: "BYE", IsRequest: true,
			Raw: byeFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	b := []store.MsgRow{
		{CallID: "b1", Ts: 150, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
		{CallID: "b1", Ts: 350, Method: "BYE", IsRequest: true,
			Raw: byeFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
	}
	if err := rt.Ingest("kamailio", "demo", "lab", a, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kamailio", "test", "stage", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("a1"); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("b1"); err != nil {
		t.Fatal(err)
	}
	// 不跨租户合组：各自单例成组。
	for _, id := range []string{"a1", "b1"} {
		gid, members, err := st.GroupOf(id)
		if err != nil {
			t.Fatal(err)
		}
		if gid != id || !slices.Equal(members, []string{id}) {
			t.Fatalf("通话 %s 跨租户合组: gid=%q members=%v", id, gid, members)
		}
	}
	// 通话行租户正确落库；ListCalls 按租户过滤各自只返回一条。
	ca, _, _, _, _, err := st.CallFull("a1")
	if err != nil {
		t.Fatal(err)
	}
	cb, _, _, _, _, err := st.CallFull("b1")
	if err != nil {
		t.Fatal(err)
	}
	if ca.Project != "demo" || ca.Env != "lab" {
		t.Fatalf("a1 租户落库错误: %+v", ca)
	}
	if cb.Project != "test" || cb.Env != "stage" {
		t.Fatalf("b1 租户落库错误: %+v", cb)
	}
	demo, err := st.ListCalls(store.CallFilter{Project: "demo", Env: "lab", Limit: 10})
	if err != nil || len(demo) != 1 || demo[0].CallID != "a1" {
		t.Fatalf("按租户 demo/lab 过滤失败: %+v err=%v", demo, err)
	}
	test, err := st.ListCalls(store.CallFilter{Project: "test", Env: "stage", Limit: 10})
	if err != nil || len(test) != 1 || test[0].CallID != "b1" {
		t.Fatalf("按租户 test/stage 过滤失败: %+v err=%v", test, err)
	}
}

// TestFinalizeCrossTenantCallIDMajority：同一 Call-ID 跨租户出现（违约回放/
// 配置错误）时，收尾按多数归属且不跨租户合并：calls 行、hop 链、诊断只取
// 多数租户的消息；少数租户的消息仍保留在库中供排查，但不出现在详情里。
func TestFinalizeCrossTenantCallIDMajority(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	demo := []store.MsgRow{
		{CallID: "x1", Ts: 100, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("x1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		{CallID: "x1", Ts: 300, Method: "BYE", IsRequest: true,
			Raw: byeFrom("x1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	stage := []store.MsgRow{
		{CallID: "x1", Ts: 110, Method: "INVITE", IsRequest: true,
			Raw: inviteFrom("x1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	if err := rt.Ingest("kam-a", "demo", "lab", demo, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("kam-b", "test", "stage", stage, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("x1"); err != nil {
		t.Fatal(err)
	}
	c, msgs, legs, _, _, err := st.CallFull("x1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "demo" || c.Env != "lab" {
		t.Fatalf("应归属多数租户 demo/lab: %+v", c)
	}
	for _, m := range msgs {
		if m.Project != "demo" || m.Env != "lab" || m.Hop != "kam-a" {
			t.Fatalf("详情混入少数租户消息: %+v", m)
		}
	}
	for _, l := range legs {
		if l.Hop != "kam-a" {
			t.Fatalf("详情混入少数租户媒体腿: %+v", l)
		}
	}
	// 少数租户不再单独出现同名通话（Call-ID 全局主键），但消息仍保留。
	if got, err := st.ListCalls(store.CallFilter{Project: "test", Env: "stage", Limit: 10}); err != nil || len(got) != 0 {
		t.Fatalf("少数租户不应有独立通话行: %+v err=%v", got, err)
	}
	if raw, err := st.ListMsgsByCall("x1"); err != nil || len(raw) != 3 {
		t.Fatalf("原始消息应保留全部 3 条: %d err=%v", len(raw), err)
	}
}

// TestFinalizeSkipsNonInviteDialog：REGISTER 等非 INVITE 开局的消息保留在
// signaling_msgs（证据），但不得生成 calls 行/诊断，避免通话列表出现
// From/To 为空、state=null 的伪通话。
func TestFinalizeSkipsNonInviteDialog(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	regRaw := "REGISTER sip:172.20.0.10 SIP/2.0\r\n" +
		"Call-ID: reg-1\r\nCSeq: 1 REGISTER\r\n" +
		"From: <sip:1001@172.20.0.10>;tag=1\r\nTo: <sip:1001@172.20.0.10>\r\n" +
		"Content-Length: 0\r\n\r\n"
	okRaw := "SIP/2.0 200 OK\r\n" +
		"Call-ID: reg-1\r\nCSeq: 1 REGISTER\r\n" +
		"From: <sip:1001@172.20.0.10>;tag=1\r\nTo: <sip:1001@172.20.0.10>;tag=2\r\n" +
		"Content-Length: 0\r\n\r\n"
	msgs := []store.MsgRow{
		{CallID: "reg-1", Ts: 100, Method: "REGISTER", IsRequest: true, Raw: regRaw},
		{CallID: "reg-1", Ts: 110, Status: "200 OK", Raw: okRaw},
	}
	if err := rt.Ingest("ua-a", "default", "default", msgs, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.FinalizeNow("reg-1"); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(store.CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("REGISTER 不应生成通话行：%+v", calls)
	}
	saved, err := st.ListMsgsByCall("reg-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 2 {
		t.Fatalf("REGISTER 信令应保留作证据，got %d 条", len(saved))
	}
}

// TestAppendRelayViewsReturnsViews M9 回归：appendRelayViews 追加的中继 hop 视图
// 必须体现在返回值里（此前调用方丢弃返回值，relay 行从未写入 rtp_streams ——
// M8.1 遗留的真正根因）。构造：成员视图 1 个 hop（有腿），agent 表登记
// media-relay 角色 hop，hop 流表有与其腿端点匹配的流 → 返回的视图应含 relay hop。
func TestAppendRelayViewsReturnsViews(t *testing.T) {
	st := openTestStore(t)
	cfg := testServerConfig()
	rt := NewRuntime(st, cfg)
	now := time.Unix(1000, 0)
	// 成员视图：hop=ua（有 SIP+SDP，腿端点 10.9.0.9:30002）。inviteWithSDP 的
	// Call-ID 固定为占位符无法参数化，直接拼一份带 SDP 的 INVITE：
	inv := "INVITE sip:200@10.9.0.8 SIP/2.0\r\nVia: SIP/2.0/UDP 10.9.0.9:5060\r\n" +
		"From: <sip:100@10.9.0.9>;tag=a\r\nTo: <sip:200@10.9.0.8>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n" +
		"Content-Type: application/sdp\r\n\r\n" + sdpBody("10.9.0.9", 30002)
	msgs := []store.MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inv}}
	if err := rt.Ingest("ua", "default", "default", msgs, nil, now); err != nil {
		t.Fatal(err)
	}
	views, err := rt.buildViews("c1")
	if err != nil || len(views) == 0 {
		t.Fatalf("成员视图应存在: %v %v", views, err)
	}
	// 登记 relay hop（media-relay 角色）并写 hop 流表：与 legs 端点 10.9.0.9 精确匹配
	if err := st.TouchAgentSrc("default", "default", "relay", store.AgentSrcHEP, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnvConfig("default", "default", []config.Component{
		{Name: "relay", Role: config.RoleMediaRelay, IPs: []string{"10.9.0.30"}},
		{Name: "ua", Role: config.RoleEndpoint, IPs: []string{"10.9.0.9"}},
	}, "t", now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	rt.InventoryProvider().Invalidate("default", "default")
	deltas := []store.HopStreamRow{{SrcIP: "10.9.0.30", SrcPort: 30088, DstIP: "10.9.0.9",
		DstPort: 30002, SSRC: 7, Packets: 100, FirstTs: 150, LastTs: 200}}
	if err := rt.IngestHEP("relay", "default", "default", "", nil, deltas, now); err != nil {
		t.Fatal(err)
	}
	out, err := rt.appendRelayViews("c1", "default", "default", views)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range out {
		if v.hop == "relay" && len(v.dbStreams) > 0 {
			found = true
		}
	}
		if !found {
			t.Fatalf("返回的视图应包含 relay 中继视图（M9 修复）：hops=%v", hopNames(out))
		}
	}

// TestAppendRelayViewsFiltersUnrelatedAndStaleStreams M9.3 回归：
// appendRelayViews 必须要求两端端口同时匹配且时间窗重叠，防止 rtpengine
// 复用端口把其它通话或几小时前的历史流混入本通话；同时保留本通话的精确
// RTCP 流（两端 +1）与 NAT 伪装 RTCP 流（NAT 组件 IP + 端口 +1）。
func TestAppendRelayViewsFiltersUnrelatedAndStaleStreams(t *testing.T) {
	st := openTestStore(t)
	cfg := testServerConfig()
	rt := NewRuntime(st, cfg)
	now := time.UnixMilli(1_798_215_000_000)

	// 通话时间窗：[1_798_214_984_000 .. 1_798_215_012_000]
	tStart := int64(1_798_214_984_000)
	tEnd := int64(1_798_215_012_000)
	views := []hopView{{
		hop: "ua-b",
		call: &dialog.Call{
			CallID:    "b-leg",
			StartedAt: time.UnixMilli(tStart),
			EndedAt:   time.UnixMilli(tEnd),
		},
		ruleLegs: []media.LegRow{{
			LocalEP:  "172.20.0.30:30036",
			RemoteEP: "172.21.0.3:5644",
			Codec:    "PCMU/8000",
		}},
	}}
	if err := st.TouchAgentSrc("default", "default", "rtpengine", store.AgentSrcHEP, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnvConfig("default", "default", []config.Component{
		{Name: "rtpengine", Role: config.RoleMediaRelay, IPs: []string{"172.20.0.30"}},
		{Name: "natsim", Role: config.RoleNAT, IPs: []string{"172.20.0.50"}},
		{Name: "ua-a", Role: config.RoleEndpoint, IPs: []string{"172.20.0.101"}},
		{Name: "ua-b", Role: config.RoleEndpoint, IPs: []string{"172.21.0.3"}},
	}, "t", now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	rt.InventoryProvider().Invalidate("default", "default")

	deltas := []store.HopStreamRow{
		// 1) 本通话 NAT 伪装 RTCP（.50:5645 -> .30:30037，端口均 +1 且时间窗重叠）：应保留
		{SrcIP: "172.20.0.50", SrcPort: 5645, DstIP: "172.20.0.30", DstPort: 30037,
			SSRC: 1, Packets: 2501, FirstTs: tStart + 1000, LastTs: tEnd - 500},
		// 2) 无关通话单端误命中（ua-a .101:15931 -> .30:30053，30053 离 30036 差 17；
		// 即使离 30054 差 1，另一端 .101:15931 也不匹配）：应拒绝
		{SrcIP: "172.20.0.101", SrcPort: 15931, DstIP: "172.20.0.30", DstPort: 30053,
			SSRC: 2, Packets: 3754, FirstTs: tStart + 1000, LastTs: tEnd - 500},
		// 3) 几小时前旧通话复用同端口（两端端口完全相同但时间窗早 2 天）：应拒绝
		{SrcIP: "172.21.0.3", SrcPort: 5645, DstIP: "172.20.0.30", DstPort: 30037,
			SSRC: 3, Packets: 9999, FirstTs: tStart - 48*3600*1000, LastTs: tStart - 47*3600*1000},
	}
	if err := rt.IngestHEP("rtpengine", "default", "default", "", nil, deltas, now); err != nil {
		t.Fatal(err)
	}
	out, err := rt.appendRelayViews("b-leg", "default", "default", views)
	if err != nil {
		t.Fatal(err)
	}
	var got []store.StreamRow
	for _, v := range out {
		if v.hop == "rtpengine" {
			got = v.dbStreams
		}
	}
	if len(got) != 1 {
		t.Fatalf("应只保留 1 条本通话 NAT-RTCP 流，实际 %d 条: %+v", len(got), got)
	}
	if got[0].SrcIP != "172.20.0.50" || got[0].SrcPort != 5645 || got[0].DstPort != 30037 {
		t.Fatalf("保留流不符: %+v", got[0])
	}
}

func hopNames(views []hopView) []string {
	out := make([]string, 0, len(views))
	for _, v := range views {
		out = append(out, v.hop)
	}
	return out
}
