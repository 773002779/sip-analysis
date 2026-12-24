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
	return r.ingestWithSource(agentID, project, env, store.AgentSrcGRPC, sip, deltas, now)
}

// ingestWithSource 是 Ingest 的实现核心：source 决定 agent 登记来源
// （agent gRPC / hep 直报）与候选组件的来源标注。落库后把本批观测中
// 未命中组件清单的 IP 自动登记为候选组件（尽力而为，失败只记日志）。
func (r *Runtime) ingestWithSource(agentID, project, env, source string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	// agent 上报自动登记项目（幂等，管理台未预先建项也能出现在元数据里）；
	// 失败只打日志不阻断上报——登记失败不影响本批数据落库。
	if err := r.st.EnsureProject(project, now.UnixMilli()); err != nil {
		log.Printf("登记项目 %s 失败: %v", project, err)
	}
	// 用新切片而非 sip[:0] 原地复用：避免改写调用方底层数组（后续任务/重试
	// 可能复用同一批次切片），Hop/租户覆盖只发生在副本上。
	clean := make([]store.MsgRow, 0, len(sip))
	for _, m := range sip {
		if m.CallID == "" {
			continue // 无 Call-ID 的畸形消息：丢弃（不入脏表、不落库）
		}
		m.Hop = agentID
		m.Project, m.Env = project, env
		clean = append(clean, m)
	}
	if len(clean) > 0 {
		if err := r.st.SaveMsgsHop(agentID, clean); err != nil {
			return err
		}
	}
	if len(deltas) > 0 {
		if err := r.st.UpsertHopStreams(project, env, agentID, deltas); err != nil {
			return err
		}
	}
	// agent 上报即视为存活：即便本批没有可落库的信令（纯跳流/全被丢弃）也刷新。
	if err := r.st.TouchAgentSrc(project, env, agentID, source, now.UnixMilli()); err != nil {
		return err
	}
	r.mu.Lock()
	r.agents[agentID] = now
	for _, m := range clean {
		r.lastActive[m.CallID] = now
	}
	r.mu.Unlock()
	// 组件自动登记（M9）：把清单外的观测 IP 收进候选表，管理台确认后生效。
	// 尽力而为：登记失败不影响本批数据与 Ack。
	r.registerCandidates(agentID, project, env, source, clean, deltas, now)
	return nil
}

// registerCandidates 把本批观测中未命中组件清单的 IP upsert 进候选表。
// 只在 inv 为 nil 或 IP 未登记时登记（已登记 IP 是正式组件，无需候选）。
func (r *Runtime) registerCandidates(agentID, project, env, source string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) {
	inv := r.inv.For(project, env)
	seen := map[string]bool{}
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		if _, ok := inv.ComponentForIP(ip); ok {
			return // 已是正式组件
		}
		if err := r.st.UpsertComponentCandidate(project, env, ip, agentID, source, now.UnixMilli()); err != nil {
			log.Printf("登记候选组件失败（%s/%s %s）: %v", project, env, ip, err)
		}
	}
	for _, m := range sip {
		add(m.SrcIP)
		add(m.DstIP)
	}
	for _, d := range deltas {
		add(d.SrcIP)
		add(d.DstIP)
	}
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
type hepIngestFunc = func(agentID, project, env string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error

// IngestHEP 是 HEP 批次的落库入口：与 Ingest 相同，但 deltas 标记为 hep 来源、
// agent 登记来源也标记为 hep（采集点列表区分 sidecar agent 与 HEP 直报，M9）。
func (r *Runtime) IngestHEP(agentID, project, env string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	for i := range deltas {
		deltas[i].Src = store.StreamSrcHEP
	}
	return r.ingestWithSource(agentID, project, env, store.AgentSrcHEP, sip, deltas, now)
}
