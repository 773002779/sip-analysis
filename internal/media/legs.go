// Package media 把 SDP 协商端点与 RTP 流关联成媒体腿。
package media

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"siptrace/internal/rtp"
	"siptrace/internal/sdp"
	"siptrace/internal/sip"
)

// LegRow 是一条媒体腿的关联结果。
type LegRow struct {
	CallID            string
	Hop               string // 采集点（agent_id）；单机/回放为空
	LocalEP, RemoteEP string // "ip:port"
	OfferCodec        string // offer SDP 编码（编码不匹配规则用）
	AnswerCodec       string // answer SDP 编码（编码不匹配规则用）
	Codec             string // 生效编码（answer 侧；answer 未到时为 offer 编码）
	Direction         string // forward/reverse
}

type leg struct {
	callID      string
	endpoint    [2]string // offer 侧端点 / answer 侧端点
	offerCodec  string
	answerCodec string
	codec       string // 生效编码
}

// Registry 按 Call-ID 维护 SDP 学到的端点，并把流表归属到腿。
type Registry struct {
	mu   sync.Mutex
	legs map[string]*leg // callID → leg
}

func NewRegistry() *Registry { return &Registry{legs: map[string]*leg{}} }

// OnSDP 记录一次 SDP（offer 或 answer）。端点=会话级 c= 地址 + 首条 m= 端口。
// 同一 callID 首次 SDP 为 offer，第二次为 answer；各自端点与编码分别记录。
func (r *Registry) OnSDP(callID string, sess *sdp.Session, msgTs int64) {
	if sess == nil || len(sess.Media) == 0 {
		return
	}
	ep := fmt.Sprintf("%s:%d", sess.ConnAddr, sess.Media[0].Port)
	codec := sess.Media[0].Rtpmap
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.legs[callID]
	if !ok {
		r.legs[callID] = &leg{callID: callID, endpoint: [2]string{ep, ""}, offerCodec: codec, codec: codec}
		return
	}
	if l.endpoint[1] == "" { // 第二次是 answer
		l.endpoint[1] = ep
		l.answerCodec = codec
		if codec != "" {
			l.codec = codec
		} // 生效编码取 answer
	}
}

// fill 把腿身份与三种编码填入关联行。
func (l *leg) fill(row *LegRow) {
	row.CallID = l.callID
	row.OfferCodec = l.offerCodec
	row.AnswerCodec = l.answerCodec
	row.Codec = l.codec
}

// LegsOf 返回该通话的媒体腿。
func (r *Registry) LegsOf(callID string) []LegRow {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.legs[callID]
	if !ok {
		return nil
	}
	row := LegRow{
		LocalEP:   l.endpoint[0],
		RemoteEP:  l.endpoint[1],
		Direction: "forward",
	}
	l.fill(&row)
	return []LegRow{row}
}

// Match 把流表统计归属到腿，返回每条流的关联行（含方向）。
// 先按五元组端点精确匹配（forward: offer→answer，reverse: answer→offer）；
// 精确匹配失败后回退到"接收端端点"归属：NAT 改写源地址后源端点不再等于
// 协商端点，但目的端点仍是腿的接收端——dst==answer 端点记 forward，
// dst==offer 端点记 reverse。这样 NAT 流不再被误判为未知流（R-NAT-02 因此
// 端到端可达，R-MEDIA-04 不再假报"无媒体"）。流的观测端点保持为 src/dst。
// 腿按 Call-ID 排序遍历，多个腿可匹配时取首个，结果不依赖 map 顺序。
func (r *Registry) Match(stats []rtp.StreamStats) []LegRow {
	r.mu.Lock()
	defer r.mu.Unlock()
	callIDs := make([]string, 0, len(r.legs))
	for id := range r.legs {
		callIDs = append(callIDs, id)
	}
	sort.Strings(callIDs)

	out := make([]LegRow, 0, len(stats))
	for _, s := range stats {
		src := fmt.Sprintf("%s:%d", s.SrcIP, s.SrcPort)
		dst := fmt.Sprintf("%s:%d", s.DstIP, s.DstPort)
		row := LegRow{LocalEP: src, RemoteEP: dst, Direction: "forward"}
		matched := false
		// 第一轮：精确五元组端点对。
		for _, id := range callIDs {
			l := r.legs[id]
			if l.endpoint[1] == "" {
				continue // 未完成 offer/answer 的腿不归属流
			}
			if src == l.endpoint[0] && dst == l.endpoint[1] {
				l.fill(&row)
				matched = true
				break
			}
			if src == l.endpoint[1] && dst == l.endpoint[0] {
				l.fill(&row)
				row.Direction = "reverse"
				matched = true
				break
			}
		}
		// 第二轮：接收端端点回退（NAT 改写源地址等场景）。
		if !matched {
			for _, id := range callIDs {
				l := r.legs[id]
				if l.endpoint[1] == "" {
					continue
				}
				if dst == l.endpoint[1] { // 收到发往 answer 端点的流 → forward
					l.fill(&row)
					row.Direction = "forward"
					matched = true
					break
				}
				if dst == l.endpoint[0] { // 收到发往 offer 端点的流 → reverse
					l.fill(&row)
					row.Direction = "reverse"
					matched = true
					break
				}
			}
		}
		out = append(out, row)
	}
	return out
}

// RegisterSDP 按 M2 管线同样规则把一条 SIP 消息的 SDP 注册到 reg：
// 仅 INVITE 请求与 CSeq=INVITE 的 2xx 响应参与；同一通话（以 seen 记录）
// 只接受第一个请求侧 SDP（200 之前到达的重传 INVITE 不得被当作 answer）；
// 首见 offer 的会话地址记入 offerAddr。
//
// seen/offerAddr 由调用方按作用域提供且不可为 nil：管线一次回放共用一对，
// 收尾引擎为每个成员、每个 hop 各用一对（不同 hop 的观测互不影响）。
func RegisterSDP(reg *Registry, callID string, m *sip.Message, pktTs int64,
	seen map[string]struct{}, offerAddr map[string]string) {
	if !isSdpCandidate(m) {
		return
	}
	sess, err := sdp.FromSIP(m.Raw)
	if err != nil {
		return
	}
	_, ok := seen[callID]
	// 请求侧（INVITE）SDP 只注册首个：200 之前到达的重传 INVITE 会被
	// Registry.OnSDP 当作 answer，导致腿端点自指、流全部失配并误报
	// R-MEDIA-04。响应侧（200+SDP）始终注册，作为 answer。
	if m.IsRequest && ok && len(sess.Media) > 0 {
		return
	}
	if !ok && len(sess.Media) > 0 {
		seen[callID] = struct{}{}
		offerAddr[callID] = sess.ConnAddr
	}
	reg.OnSDP(callID, sess, pktTs)
}

// isSdpCandidate 判断消息是否属于携带需注册 SDP 的对话建立路径。
func isSdpCandidate(m *sip.Message) bool {
	if m.IsRequest {
		return m.Method == "INVITE"
	}
	code := statusCode(m.Status)
	return code >= 200 && code < 300 && m.CSeqMethod == "INVITE"
}

// statusCode 取响应行状态码数值（"200 OK" → 200；畸形返回 0）。
func statusCode(status string) int {
	f := strings.Fields(status)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}
