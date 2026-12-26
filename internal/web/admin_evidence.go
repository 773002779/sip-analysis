// admin_evidence.go：管理台「证据」页 API（M8）。
//   - GET /api/admin/evidence?project=&env=       枚举已有 agent 证据分片；
//   - GET /api/admin/evidence/file                下载单个分片 pcap；
//   - GET /api/admin/evidence/call                单通话 pcap 导出（按 Call-ID）。
//
// 路径拼接全部收敛在 evidenceManager 的 sanitizeSeg + 归一化前缀校验里，
// 拒绝目录穿越；单通话导出按首末信令时间窗（±30s）与 SIP 四元组 + SDP 媒体
// 地址集合流式扫分片 pcap，命中包直写响应（pcapgo.Writer，不落临时文件）。
package web

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/capture"
	"siptrace/internal/config"
	"siptrace/internal/server"
	"siptrace/internal/store"
)

// evidenceFiles 是证据页对文件系统的能力面（server.evidenceManager 的窄接口，
// 便于测试注入临时目录）。
type evidenceFiles struct {
	mgr *server.EvidenceManager
}

// EvidenceSource 是 Options 注入的证据能力（nil = 不注册证据路由，向后兼容）。
type EvidenceSource struct {
	Manager *server.EvidenceManager
}

// handleAdminEvidence 枚举：?project=&env= 收口到租户（项目管理员只能看自己
// 项目），返回每个 agent 的两个分片元信息（size/mtime；不存在时分片为 null）。
func handleAdminEvidence(ev *EvidenceSource, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ev == nil || ev.Manager == nil {
			adminErr(w, http.StatusNotImplemented, "evidence 未启用（server.yaml 未配置 evidence.dir）")
			return
		}
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), false)
		if !ok {
			return
		}
		env := r.URL.Query().Get("env")
		if env != "" {
			if err := config.ValidateTenantName("env", env); err != nil {
				adminErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		refs, err := ev.Manager.ListAgents()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "枚举证据目录失败")
			return
		}
		type shard struct {
			Path  string `json:"path"`
			Size  int64  `json:"size"`
			Mtime int64  `json:"mtime"`
		}
		type row struct {
			Project string  `json:"project"`
			Env     string  `json:"env"`
			Agent   string  `json:"agent"`
			Shards  [2]*any `json:"shards"`
		}
		out := []row{}
		for _, ref := range refs {
			if project != "" && ref.Project != project {
				continue
			}
			if env != "" && ref.Env != env {
				continue
			}
			rw := row{Project: ref.Project, Env: ref.Env, Agent: ref.Agent}
			for i, p := range ev.Manager.Shards(ref.Project, ref.Env, ref.Agent) {
				if fi, err := os.Stat(p); err == nil {
					var v any = shard{Path: fi.Name(), Size: fi.Size(), Mtime: fi.ModTime().UnixMilli()}
					rw.Shards[i] = &v
				}
			}
			out = append(out, rw)
		}
		adminJSON(w, http.StatusOK, map[string]any{"agents": out})
	}
}

// handleAdminEvidenceFile 下载分片：?project&env&agent&shard=0|1。
// 只接受结构化键；路径拼接收敛在 mgr.shardFile（归一化前缀校验）。
func handleAdminEvidenceFile(ev *EvidenceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ev == nil || ev.Manager == nil {
			adminErr(w, http.StatusNotImplemented, "evidence 未启用")
			return
		}
		q := r.URL.Query()
		project, ok := resolveProject(w, r, q.Get("project"), true)
		if !ok {
			return
		}
		env, agent := q.Get("env"), q.Get("agent")
		if err := config.ValidateTenantName("env", env); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := config.ValidateAgentID(agent); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		shard, err := strconv.Atoi(q.Get("shard"))
		if err != nil || (shard != 0 && shard != 1) {
			adminErr(w, http.StatusBadRequest, "shard 取值非法（可选 0/1）")
			return
		}
		// 项目管理员只能取自己项目的分片（resolveProject 已收口 project）。
		f, err := ev.Manager.ShardFile(project, env, agent, shard)
		if err != nil {
			if os.IsNotExist(err) {
				adminErr(w, http.StatusNotFound, "分片不存在（该 agent 尚未上送包或已轮转）")
				return
			}
			adminErr(w, http.StatusBadRequest, "分片路径非法")
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取分片元信息失败")
			return
		}
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=%q", sanitizeFilename(agent, shard)))
		http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
	}
}

// sanitizeFilename 构造安全的下载文件名（不含路径分隔与引号）。
func sanitizeFilename(agent string, shard int) string {
	name := agent
	for _, c := range []string{"/", "\\", "..", "\""} {
		name = replaceAll(name, c, "_")
	}
	if name == "" || name == "." {
		name = "_"
	}
	return fmt.Sprintf("%s-ring%d.pcap", name, shard)
}

func replaceAll(s, old, new string) string {
	for {
		i := indexOf(s, old)
		if i < 0 {
			return s
		}
		s = s[:i] + new + s[i+len(old):]
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// handleAdminEvidenceCall 单通话 pcap 导出：按 call_id 查库取首末信令时间窗
//（±30s 缓冲）与涉及 IP/端口集合（SIP 四元组 + SDP 媒体地址），流式扫两个
// 分片，命中时间窗且四元组命中的包重写进响应。
func handleAdminEvidenceCall(ev *EvidenceSource, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ev == nil || ev.Manager == nil {
			adminErr(w, http.StatusNotImplemented, "evidence 未启用")
			return
		}
		q := r.URL.Query()
		callID := q.Get("call_id")
		if callID == "" {
			adminErr(w, http.StatusBadRequest, "缺少 call_id 参数")
			return
		}
		call, msgs, _, streams, _, err := st.CallFull(callID)
		if err != nil {
			adminErr(w, http.StatusNotFound, "通话不存在")
			return
		}
		// 租户收口：项目管理员只能导出自己项目的通话。
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if a.Role != "super" && a.Project != call.Project {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		project, env := call.Project, call.Env
		if project == "" {
			project = "default"
		}
		if env == "" {
			env = "default"
		}
		winLoUs, winHiUs := callWindow(msgs, streams)
		epIPs := callEndpoints(msgs, streams)
		agent := q.Get("agent") // 可选：限定采集点；空 = 扫该租户全部 agent
		refs, err := ev.Manager.ListAgents()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "枚举证据目录失败")
			return
		}
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=%q", url.PathEscape(exportName(callID))))
		// 先收集命中包再统一写出：X-Siptrace-Matched 头必须在首字节写出前
		// 设置（Go 的响应头在首次 Write 时提交）。单通话命中包通常很小，
		// 内存缓冲可控；flush 到响应仍是一次 pcapgo 写。
		var matched []matchedPacket
		outLinkType := layers.LinkTypeEthernet
		for _, ref := range refs {
			if ref.Project != project || ref.Env != env {
				continue
			}
			if agent != "" && ref.Agent != agent {
				continue
			}
			for shard := 0; shard <= 1; shard++ {
				f, err := ev.Manager.ShardFile(ref.Project, ref.Env, ref.Agent, shard)
				if err != nil {
					continue
				}
				mp, lt, _ := collectMatchingPackets(f, winLoUs, winHiUs, epIPs)
				f.Close()
				if len(mp) > 0 && lt != 0 {
					outLinkType = lt
				}
				matched = append(matched, mp...)
			}
		}
		w.Header().Set("X-Siptrace-Matched", strconv.Itoa(len(matched)))
		pw := pcapgo.NewWriter(w)
		pw.WriteFileHeader(65536, outLinkType)
		for _, m := range matched {
			pw.WritePacket(m.ci, m.data)
		}
	}
}

// callWindow 返回导出时间窗 [min-30s, max+30s]（unix 微秒；pcap 时间戳粒度）。
func callWindow(msgs []store.MsgRow, streams []store.StreamRow) (int64, int64) {
	var minMs, maxMs int64
	for _, m := range msgs {
		if m.Ts > 0 && (minMs == 0 || m.Ts < minMs) {
			minMs = m.Ts
		}
		if m.Ts > maxMs {
			maxMs = m.Ts
		}
	}
	for _, s := range streams {
		if s.FirstTs > 0 && (minMs == 0 || s.FirstTs < minMs) {
			minMs = s.FirstTs
		}
		if s.LastTs > maxMs {
			maxMs = s.LastTs
		}
	}
	const buf = 30 * 1000
	return (minMs - buf) * 1000, (maxMs + buf) * 1000
}

// callEndpoints 收集通话涉及的 IP 集合：信令四元组 + RTP 流四元组（SDP 媒体
// 地址已由流表覆盖）。集合用于导出时的快速过滤。
func callEndpoints(msgs []store.MsgRow, streams []store.StreamRow) map[string]bool {
	ips := map[string]bool{}
	add := func(ip string) {
		if ip != "" && net.ParseIP(ip) != nil {
			ips[ip] = true
		}
	}
	for _, m := range msgs {
		add(m.SrcIP)
		add(m.DstIP)
	}
	for _, s := range streams {
		add(s.SrcIP)
		add(s.DstIP)
	}
	return ips
}

// matchedPacket 是导出命中包（缓冲后统一写出）。
type matchedPacket struct {
	ci   gopacket.CaptureInfo
	data []byte
}

// collectMatchingPackets 读一个 pcap 分片，收集时间窗内且端点 IP 命中的包。
// pcap 包时间戳单调（抓包环保证），超出上界即停。
func collectMatchingPackets(f *os.File, winLo, winHiUs int64, eps map[string]bool) ([]matchedPacket, layers.LinkType, error) {
	rd, err := pcapgo.NewReader(f)
	if err != nil {
		return nil, layers.LinkTypeEthernet, err // 头损坏/半写分片：跳过（轮转中被读到的可能性极低）
	}
	decLT := rd.LinkType()
	var out []matchedPacket
	for {
		data, ci, err := rd.ReadPacketData()
		if err != nil {
			return out, decLT, nil // EOF 或损坏尾包：以已读为准
		}
		tsUs := ci.Timestamp.UnixMicro()
		if tsUs < winLo {
			continue
		}
		if tsUs > winHiUs {
			return out, decLT, nil // 分片按时间滚动：后续只会更晚
		}
		if !packetTouches(data, decLT, eps) {
			continue
		}
		d := make([]byte, len(data))
		copy(d, data) // pcapgo 读缓冲复用，入缓冲前必须 copy
		out = append(out, matchedPacket{ci: ci, data: d})
	}
}

// packetTouches 判断原始帧（Ethernet 或 Linux SLL）的 IPv4/IPv6 源或目的是否在端点集合中。
func packetTouches(data []byte, linkType layers.LinkType, eps map[string]bool) bool {
	if len(eps) == 0 {
		return true // 无端点信息（如纯回放旧库）：时间窗命中即导出
	}
	p := capture.DecodePacket(data, linkType)
	if nl := p.NetworkLayer(); nl != nil {
		f := nl.NetworkFlow()
		if eps[f.Src().String()] || eps[f.Dst().String()] {
			return true
		}
	}
	return false
}

// exportName 构造导出文件名：call_id 经转义后的安全形式 + .pcap。
func exportName(callID string) string {
	name := url.PathEscape(callID)
	for _, c := range []string{"/", "\\", "..", "\"", "%2F", "%5C"} {
		name = replaceAll(name, c, "_")
	}
	if name == "" {
		name = "call"
	}
	return name + ".pcap"
}

// 导出时间窗的测试辅助（供 evidence_test 断言）。
var _ = time.Now
