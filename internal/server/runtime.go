// Package server 是聚合侧：接收 agent 上报、按 hop 落库、空闲收尾、
// 跨 hop 合组诊断；查询仍走 store，Web 层不感知 Runtime。
package server

import (
	"context"
	"log"
	"sort"
	"sync"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// Runtime 是 server 的内存态：只保留“哪些通话最近有活动”的脏表与
// agent 最近上报时间；对话/媒体/规则全部在收尾时从库中重建。
type Runtime struct {
	st  *store.Store
	cfg config.ServerConfig
	inv *topology.InventoryProvider
	aiq *AIQueue // AI 异步队列（cmd 层装配后注入，可为 nil）
	ev  *EvidenceManager // 服务端统一证据（M8；未配置时 nil）

	mu         sync.Mutex
	lastActive map[string]time.Time
	agents     map[string]time.Time
}

// NewRuntime 构造 Runtime；脏表与 agent 表为空。组件清单经
// InventoryProvider 按 (project, env) 解析：env_configs 有覆盖用覆盖，
// 否则回落 server.yaml 的全局清单；读库失败同样回落（IP 节点不阻断收尾）。
// M8：evidence.dir 非空时启用服务端证据环（agent 包上送落盘）。
func NewRuntime(st *store.Store, cfg config.ServerConfig) *Runtime {
	inv := topology.NewInventoryProvider(func(project, env string) ([]config.Component, bool, error) {
		ec, ok, err := st.GetEnvConfig(project, env)
		return ec.Components, ok, err
	}, cfg.Topology.Components)
	var ev *EvidenceManager
	if cfg.Evidence.Dir != "" {
		ev = NewEvidenceManager(cfg.Evidence)
	}
	return &Runtime{
		st:         st,
		cfg:        cfg,
		inv:        inv,
		ev:         ev,
		lastActive: map[string]time.Time{},
		agents:     map[string]time.Time{},
	}
}

// Evidence 返回证据管理器（未配置证据段时 nil）。gRPC Send 与 cmd 收尾用。
func (r *Runtime) Evidence() *EvidenceManager { return r.ev }

// CloseEvidence 关闭全部证据环（停机收尾；未启用时 no-op）。
func (r *Runtime) CloseEvidence() {
	if r.ev != nil {
		r.ev.Close()
	}
}

// Inventory 返回组件清单（测试/诊断用）：默认租户口径，兼容旧调用。
func (r *Runtime) Inventory() *topology.Inventory { return r.inv.For("default", "default") }

// ErrTenantNotRegistered 表示上报的 (project, env) 未在服务端登记（M12）：
// 采集侧必须先在管理台创建项目与环境，未登记租户的上报一律拒绝。
// 哨兵定义在 store（hep/web/server 均已依赖它，避免跨包导入循环）。
var ErrTenantNotRegistered = store.ErrTenantNotRegistered

// InventoryProvider 暴露清单提供者给 cmd 层装配 Web，与 Runtime 共用同一份缓存。
func (r *Runtime) InventoryProvider() *topology.InventoryProvider { return r.inv }

// SetAIQueue 注入 AI 异步队列（NewRuntime 之后装配，收尾侧自动触发用）。
func (r *Runtime) SetAIQueue(q *AIQueue) { r.aiq = q }

// Ingest 接收一批 agent 上报：信令按 hop 幂等入库、跳流增量累加，
// 并刷新通话活动时间（收尾调度依据）。now 用服务器接收时间（NTP 前提下的兜底锚定）。
//
// hop 一律取服务器认定的 agentID：调用方载荷里的 Hop 不可信，会被覆盖。
// project/env 是批次的租户，同样以服务器收到的值为准写回每行信令；空值不
// 在此兜底（配置层才兜底），server 端直接拒绝，避免写入无人认领的租户。
// 无 Call-ID 的畸形信令整行丢弃——不落库、不进脏表，也不影响同批其他行。
// 空 Call-ID 行被丢弃后仍需为 agent 刷新 last_seen（纯跳流批次同理）。
// 来源是 gRPC sidecar（agent）：TouchAgent 按该来源登记。
func (r *Runtime) Ingest(agentID, project, env string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	if err := config.ValidateAgentID(agentID); err != nil {
		return err
	}
	if err := config.ValidateTenantName("project", project); err != nil {
		return err
	}
	if err := config.ValidateTenantName("env", env); err != nil {
		return err
	}
	return r.ingestWithSource(agentID, project, env, store.AgentSrcGRPC, "", sip, deltas, now)
}

// ingestWithSource 是 Ingest 的实现核心：source 决定 agent 登记来源
// （agent gRPC / hep / webrtc）与候选组件的来源标注；captureIP 是上报链路的
// 对端地址（采集端 IP，随 agent 登记落库，管理台采集点列表展示）。
// M11 单 Agent 多组件分流：若单条 SipRecord/HopStreamRow 携带合法的 Component(Hop)，
// 则按该组件名作为 hop 分别落库并自动登记 agent_components 绑定；为空时回落 agentID，
// 与旧版单组件 Agent / HEP 100% 兼容。
func (r *Runtime) ingestWithSource(agentID, project, env, source, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	// 采集准入（M12）：必须先在服务端登记项目与环境（管理台创建），未登记的
	// (project, env) 直接拒绝上报——杜绝无主租户随上报自动生成。
	if ok, err := r.st.ProjectEnvExists(project, env); err != nil {
		return err
	} else if !ok {
		return ErrTenantNotRegistered
	}
	sipByHop := map[string][]store.MsgRow{}
	clean := make([]store.MsgRow, 0, len(sip))
	boundComps := map[string]bool{}
	for _, m := range sip {
		if m.CallID == "" {
			continue // 无 Call-ID 的畸形消息：丢弃（不入脏表、不落库）
		}
		hop := agentID
		if m.Hop != "" && config.ValidateAgentID(m.Hop) == nil {
			hop = m.Hop
		}
		m.Hop = hop
		m.Project, m.Env = project, env
		sipByHop[hop] = append(sipByHop[hop], m)
		clean = append(clean, m)
		if hop != agentID {
			boundComps[hop] = true
		}
	}
	for hop, rows := range sipByHop {
		if err := r.st.SaveMsgsHop(hop, rows); err != nil {
			return err
		}
	}
	if len(deltas) > 0 {
		deltaByHop := map[string][]store.HopStreamRow{}
		for _, d := range deltas {
			hop := agentID
			if d.Hop != "" && config.ValidateAgentID(d.Hop) == nil {
				hop = d.Hop
			}
			d.Hop = hop
			deltaByHop[hop] = append(deltaByHop[hop], d)
			if hop != agentID {
				boundComps[hop] = true
			}
		}
		for hop, rows := range deltaByHop {
			if err := r.st.UpsertHopStreams(project, env, hop, rows); err != nil {
				return err
			}
		}
	}
	// 单 Agent 按组件分流上报时，自动记录 agent_id → component 绑定关系（尽力而为，失败只记日志）。
	if len(boundComps) > 0 {
		inv := r.inv.For(project, env)
		for compName := range boundComps {
			role := ""
			var ips []string
			if inv != nil {
				if c, ok := inv.ComponentByName(compName); ok {
					role = c.Role
					ips = c.IPs
				}
			}
			if err := r.st.UpsertAgentComponent(store.AgentComponentBinding{
				Project: project, Env: env, AgentID: agentID, ComponentName: compName,
				Role: role, IPs: ips, SIPPorts: r.invSIPPorts(project, env, compName),
				Source: "auto", UpdatedAt: now.UnixMilli(),
			}); err != nil {
				log.Printf("自动登记 agent_components(%s -> %s) 失败: %v", agentID, compName, err)
			}
		}
	}
	// agent 上报即视为存活：即便本批没有可落库的信令（纯跳流/全被丢弃）也刷新。
	if err := r.st.TouchAgentSrcIP(project, env, agentID, source, captureIP, now.UnixMilli()); err != nil {
		return err
	}
	r.mu.Lock()
	r.agents[agentID] = now
	for _, m := range clean {
		r.lastActive[m.CallID] = now
	}
	r.mu.Unlock()
	return nil
}

func (r *Runtime) invSIPPorts(project, env, compName string) []int {
	inv := r.inv.For(project, env)
	if inv == nil {
		return nil
	}
	if c, ok := inv.ComponentByName(compName); ok {
		return c.SIPPorts
	}
	return nil
}

// Dirty 返回最近有活动、待收尾的通话 ID（按字典序，输出确定）。
func (r *Runtime) Dirty() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.lastActive))
	for id := range r.lastActive {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// AgentSeen 返回该 agent 最近一次上报的服务器接收时间；未知 agent 返回零值。
func (r *Runtime) AgentSeen(agentID string) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.agents[agentID]
}

// LocalSink 是 standalone 模式的直连出口：不经 gRPC，直接进本进程 Runtime。
// 语义与 gRPC 服务端 Send 一致：按需登记 agent 主机名，hop 取 batch.AgentId。
type LocalSink struct {
	rt *Runtime
}

// NewLocalSink 构造本进程直连出口。返回类型同时满足 agent.Sink 接口。
func NewLocalSink(rt *Runtime) *LocalSink { return &LocalSink{rt: rt} }

// Ingest 把一个批次直接交给本进程 Runtime：先按需登记 agent，再做幂等落库。
// agent_id/project/env 与 gRPC Send 走同一套校验，非法值直接拒绝，
// 避免无人认领或畸形 hop/租户落库。
func (l *LocalSink) Ingest(ctx context.Context, b *ingestpb.Batch) error {
	if err := config.ValidateAgentID(b.GetAgentId()); err != nil {
		return err
	}
	if err := config.ValidateTenantName("project", b.GetProject()); err != nil {
		return err
	}
	if err := config.ValidateTenantName("env", b.GetEnv()); err != nil {
		return err
	}
	if b.GetHost() != "" {
		if err := l.rt.st.UpsertAgent(b.GetProject(), b.GetEnv(), b.GetAgentId(), b.GetHost(), time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	return l.rt.Ingest(b.GetAgentId(), b.GetProject(), b.GetEnv(), sipRecordsToRows(b.GetSip()), deltasToRows(b.GetStreams()), time.Now())
}

// HEPIngestFunc 返回 HEP 入口的落库出口：与 gRPC Send 的 Ingest 路径相同
//（校验/登记/写库），但流增量带 StreamSrcHEP 来源标记——RTCP 统计与 agent
// 包级统计同键冲突时由 store 的 last-writer-wins 语义防双计。
func (r *Runtime) HEPIngestFunc() hepIngestFunc {
	return r.IngestHEP
}

// hepIngestFunc 是 hep 包侧的类型别名（避免导入循环：hep → server 反向引用
// 通过 cmd 层装配完成，server 侧只暴露函数签名）。
type hepIngestFunc = func(agentID, project, env, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error

// IngestHEP 是 HEP 批次的落库入口：与 Ingest 相同，但 deltas 标记为 hep 来源、
// agent 登记来源也标记为 hep（采集点列表区分 sidecar agent 与 HEP 直报，M9）。
// captureIP 是 UDP 链路的对端地址（HEP 直报组件的采集端 IP）。
func (r *Runtime) IngestHEP(agentID, project, env, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	for i := range deltas {
		deltas[i].Src = store.StreamSrcHEP
	}
	return r.ingestWithSource(agentID, project, env, store.AgentSrcHEP, captureIP, sip, deltas, now)
}

// IngestWebRTC 是浏览器 WebRTC 软电话遥测上报的落库入口（M11）：
// 写入 SIP 信令、RTP 媒体质量统计（src=webrtc）、可选设备/网络遥测事件，并刷新脏表参与收尾诊断。
// captureIP 是 HTTP 链路的对端地址（上报终端的采集端 IP）。
func (r *Runtime) IngestWebRTC(agentID, project, env, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, events []store.EventRow, now time.Time) error {
	for i := range deltas {
		deltas[i].Src = store.StreamSrcWebRTC
	}
	if err := r.ingestWithSource(agentID, project, env, store.AgentSrcWebRTC, captureIP, sip, deltas, now); err != nil {
		return err
	}
	if len(events) > 0 {
		if err := r.st.SaveEvents(events); err != nil {
			log.Printf("写入 WebRTC 遥测事件失败: %v", err)
		}
	}
	return nil
}
