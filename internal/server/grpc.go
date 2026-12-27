package server

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"google.golang.org/grpc/peer"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/store"
)

// peerIPFromContext 提取 gRPC 对端的 IP（上报链路源头，即部署 agent 的主机 IP）；
// 取不到（本地直调等测试场景）返回空串。
func peerIPFromContext(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil || host == "" {
		return p.Addr.String()
	}
	return host
}

type grpcService struct {
	ingestpb.UnimplementedIngestServer
	rt *Runtime
}

// NewGRPC 返回 gRPC 上报服务实现。hop 一律取自 batch.agent_id：
// 服务器以连接的 agent 身份为准，不信任载荷内的任何 hop。
func NewGRPC(rt *Runtime) ingestpb.IngestServer { return &grpcService{rt: rt} }

// effectiveTenant 解析 agent 当前生效的 (project, env)：若管理员在控制台修改过该
// agent 的归属（agent_overrides），优先以控制台配置为准，否则使用上报值。
func (g *grpcService) effectiveTenant(agentID, reqProject, reqEnv string) (project, env string, err error) {
	if ovP, ovE, ok, err := g.rt.st.GetAgentOverride(agentID); err != nil {
		return "", "", err
	} else if ok {
		return ovP, ovE, nil
	}
	if err := config.ValidateTenantName("project", reqProject); err != nil {
		return "", "", err
	}
	if err := config.ValidateTenantName("env", reqEnv); err != nil {
		return "", "", err
	}
	return reqProject, reqEnv, nil
}

// Heartbeat 接收 agent 启动即报与周期心跳：应用控制台归属覆盖、登记 agent 运行态，
// 校验租户已登记（M12），并在 Ack 回传生效 (project, env) 与分流规则。
func (g *grpcService) Heartbeat(ctx context.Context, req *ingestpb.HeartbeatReq) (*ingestpb.HeartbeatAck, error) {
	if err := config.ValidateAgentID(req.GetAgentId()); err != nil {
		return nil, err
	}
	project, env, err := g.effectiveTenant(req.GetAgentId(), req.GetProject(), req.GetEnv())
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	// 采集准入（M12）：未登记的租户心跳直接报错，agent 据此在日志中提示
	// 「先建项目/环境」并暂停数据上报；已登记后下个心跳周期自动恢复。
	if ok, err := g.rt.st.ProjectEnvExists(project, env); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrTenantNotRegistered
	}

	localIPsJSON := "[]"
	if b, err := json.Marshal(req.GetLocalIps()); err == nil {
		localIPsJSON = string(b)
	}
	// 采集端 IP（M12）：按 gRPC 链路的对端地址登记——sidecar agent 是其所在
	// 组件容器 IP，主机网络 agent 是宿主 IP，即「部署 agent 的主机 IP」。
	captureIP := peerIPFromContext(ctx)
	detected := make([]store.AgentDetectedComponent, 0, len(req.GetDetectedComponents()))
	for _, dc := range req.GetDetectedComponents() {
		ports := make([]int, 0, len(dc.GetPorts()))
		for _, p := range dc.GetPorts() {
			ports = append(ports, int(p))
		}
		detected = append(detected, store.AgentDetectedComponent{
			ID:       dc.GetComponentId(),
			IP:       dc.GetIp(),
			IPs:      dc.GetIps(),
			Name:     dc.GetName(),
			Role:     dc.GetRole(),
			Ports:    ports,
			Evidence: dc.GetEvidence(),
		})
	}
	detectedJSON := "[]"
	if b, err := json.Marshal(detected); err == nil {
		detectedJSON = string(b)
	}
	status := req.GetStatus()
	if status == "" {
		status = "capturing"
	}
	if err := g.rt.st.UpsertAgentHeartbeat(store.AgentHeartbeatRow{
		Project:      project,
		Env:          env,
		AgentID:      req.GetAgentId(),
		Host:         req.GetHost(),
		Iface:        req.GetIface(),
		BPF:          req.GetBpf(),
		Status:       status,
		StatusDetail: req.GetStatusDetail(),
		LocalIPs:     localIPsJSON,
		DetectedJSON: detectedJSON,
		StartedAt:    req.GetStartedAtMs(),
		Version:      req.GetVersion(),
		CaptureIP:    captureIP,
		LastSeen:     now,
	}); err != nil {
		return nil, err
	}

	assigned := g.assignedRulesForAgent(project, env, req.GetAgentId())
	captureDisabled, err := g.rt.st.AgentCaptureDisabled(project, env, req.GetAgentId())
	if err != nil {
		return nil, err
	}
	return &ingestpb.HeartbeatAck{
		Project:            project,
		Env:                env,
		AssignedComponents: assigned,
		CaptureDisabled:    captureDisabled,
	}, nil
}

// assignedRulesForAgent 汇总控制台绑定给该 agent 的全部组件分流规则（经心跳热下发）。
func (g *grpcService) assignedRulesForAgent(project, env, agentID string) []*ingestpb.ComponentRule {
	seen := map[string]*ingestpb.ComponentRule{}
	add := func(name, role string, ips []string, sipPorts, rtpPorts []int) {
		if name == "" {
			return
		}
		rule, ok := seen[name]
		if !ok {
			rule = &ingestpb.ComponentRule{Name: name, Role: role}
			seen[name] = rule
		}
		if rule.Role == "" && role != "" {
			rule.Role = role
		}
		rule.Ips = mergeUniqueStrings(rule.Ips, ips)
		rule.SipPorts = mergeUniqueInt32(rule.SipPorts, sipPorts)
		rule.RtpPorts = mergeUniqueInt32(rule.RtpPorts, rtpPorts)
	}

	if bindings, err := g.rt.st.ListAgentComponents(project, env, agentID); err == nil {
		for _, b := range bindings {
			add(b.ComponentName, b.Role, b.IPs, b.SIPPorts, b.RTPPorts)
		}
	}
	if inv := g.rt.inv.For(project, env); inv != nil {
		for _, c := range inv.Components() {
			if c.AgentID == agentID || c.Name == agentID {
				add(c.Name, c.Role, c.IPs, c.SIPPorts, nil)
			}
		}
	}
	out := make([]*ingestpb.ComponentRule, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	return out
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]bool, len(base))
	out := append([]string(nil), base...)
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range extra {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func mergeUniqueInt32(base []int32, extra []int) []int32 {
	seen := make(map[int32]bool, len(base))
	out := append([]int32(nil), base...)
	for _, p := range base {
		seen[p] = true
	}
	for _, p := range extra {
		if p > 0 && p <= 65535 && !seen[int32(p)] {
			seen[int32(p)] = true
			out = append(out, int32(p))
		}
	}
	return out
}

func formatPortsInt(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	ss := make([]string, len(ports))
	for i, p := range ports {
		ss[i] = strconv.Itoa(p)
	}
	return strings.Join(ss, ", ")
}

// Send 校验 agent_id/租户归属（含控制台覆盖）、校验租户已登记（M12）、按需登记
// agent 主机名，并把批次转换为 store 行后交给 Runtime.Ingest（同步写 SQLite）。
// M8：Batch.packets 在 SIP/流落库之外写入服务端证据环（未配置 evidence 段
// 时忽略）；包的上送尽力而为，限流丢弃不影响本批信令与流统计的 Ack。
func (g *grpcService) Send(ctx context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error) {
	if err := config.ValidateAgentID(b.GetAgentId()); err != nil {
		return nil, err
	}
	project, env, err := g.effectiveTenant(b.GetAgentId(), b.GetProject(), b.GetEnv())
	if err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	// 采集准入（M12）：未登记租户的批次直接拒绝——agent 收到错误后记日志并
	// 等待服务端登记完成，不重试丢弃本批（服务端没有该租户的落库位置）。
	if ok, err := g.rt.st.ProjectEnvExists(project, env); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrTenantNotRegistered
	}
	if b.GetHost() != "" {
		if err := g.rt.st.UpsertAgent(project, env, b.GetAgentId(), b.GetHost(), nowMs); err != nil {
			return nil, err
		}
	}
	if err := g.rt.Ingest(b.GetAgentId(), project, env, sipRecordsToRows(b.GetSip()), deltasToRows(b.GetStreams()), time.Now()); err != nil {
		return nil, err
	}
	// 包落服务端证据环：每 agent 一对分片轮转，写入失败/限流不影响 Ack
	//（包上送尽力而为，本地环是唯一可靠副本）。
	if ev := g.rt.Evidence(); ev != nil && len(b.GetPackets()) > 0 {
		now := time.Now()
		for _, p := range b.GetPackets() {
			ts := time.UnixMicro(p.GetTsUs())
			ev.WritePacket(project, env, b.GetAgentId(),
				gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(p.GetData()), Length: int(p.GetOrigLen())},
				p.GetData(), now)
		}
	}
	// 与 proto 注释一致：按收到的记录数计（去重/畸形行丢弃不影响计数）。
	return &ingestpb.Ack{
		Accepted: int64(len(b.GetSip()) + len(b.GetStreams()) + len(b.GetPackets())),
		Project:  project,
		Env:      env,
	}, nil
}

// sipRecordsToRows 把 pb 信令记录转换为 store 行。M11：若单 Agent 携带了分流后的
// Component，则保留在 Hop 供 Runtime.Ingest 校验后按组件落库；为空时由 Runtime 回落 agent_id。
func sipRecordsToRows(in []*ingestpb.SipRecord) []store.MsgRow {
	out := make([]store.MsgRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.MsgRow{CallID: r.GetCallId(), Hop: r.GetComponent(), Ts: r.GetTsMs(), Method: r.GetMethod(),
			Status: r.GetStatus(), IsRequest: r.GetIsRequest(), SrcIP: r.GetSrcIp(),
			DstIP: r.GetDstIp(), DstPort: int(r.GetDstPort()), Raw: r.GetRaw()})
	}
	return out
}

// deltasToRows 把 pb 跳流增量转换为 store 行（宽类型 int32 → int 显式转换）。
func deltasToRows(in []*ingestpb.StreamDelta) []store.HopStreamRow {
	out := make([]store.HopStreamRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.HopStreamRow{Hop: r.GetComponent(), SrcIP: r.GetSrcIp(), DstIP: r.GetDstIp(),
			SrcPort: int(r.GetSrcPort()), DstPort: int(r.GetDstPort()), SSRC: r.GetSsrc(),
			Packets: int(r.GetPackets()), Lost: int(r.GetLost()), Reordered: int(r.GetReordered()),
			MaxJitter: r.GetMaxJitterMs(), AvgJitter: r.GetAvgJitterMs(),
			FirstTs: r.GetFirstTsMs(), LastTs: r.GetLastTsMs()})
	}
	return out
}
