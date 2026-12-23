// evidence.go：服务端统一证据（M8）。agent 上送的原始包按
// <dir>/<project>/<env>/<agent>/ring-{0,1}.pcap 落服务端 pcapring，
// 每 agent 一对分片轮转封顶；fd 用 LRU 关闭（max_open_rings），懒建——
// 首包到达才 New。收包限速（每 agent 字节令牌桶）是第二道闸门：超出只丢
// 包子集，SIP 与流统计照常入库。
package server

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"

	"siptrace/internal/config"
	"siptrace/internal/metrics"
	"siptrace/internal/pcapring"
)

// EvidenceManager 管理全部租户/agent 的证据环（导出给 web 层证据页使用）。
type EvidenceManager struct {
	cfg    config.EvidenceConfig
	mu     sync.Mutex
	rings  map[string]*ringEntry
	lru    []string // 最近使用序（尾部最新）；超上限从头关
	closed bool
}

type ringEntry struct {
	ring    *pcapring.Ring
	bucket  *byteLimiter
	project string
	env     string
	agent   string
}

// byteLimiter 是 server 侧每 agent 收包限速的令牌桶（与 agent 出口闸门
// 同语义；独立实现避免跨包导入）。
type byteLimiter struct {
	mu       sync.Mutex
	rate     float64
	tokens   float64
	lastFill time.Time
}

func (b *byteLimiter) take(n int, now time.Time) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	elapsed := now.Sub(b.lastFill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
		b.lastFill = now
	}
	if b.tokens >= float64(n) {
		b.tokens -= float64(n)
		return true
	}
	return false
}

// NewEvidenceManager 构造管理器；cfg.Dir 为空 = 不落盘（Enabled=false）。
func NewEvidenceManager(cfg config.EvidenceConfig) *EvidenceManager {
	return &EvidenceManager{cfg: cfg, rings: map[string]*ringEntry{}}
}

// key 归一租户/agent 维度键；所有路径拼接经 filepath.Base 化的组件防止注入。
func evidenceKey(project, env, agent string) string {
	return sanitizeSeg(project) + "|" + sanitizeSeg(env) + "|" + sanitizeSeg(agent)
}

// sanitizeSeg 把路径组件限制为安全集合：跳过空与分隔符，防御目录穿越。
// 正常值已由 config.ValidateAgentID/ValidateTenantName 校验（[A-Za-z0-9._-]），
// 这里是纵深防御：下载 API 直接拼文件名时同样调用。
func sanitizeSeg(s string) string {
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "..", "_")
	if s == "." || s == "" {
		return "_"
	}
	return s
}

// dir 返回该租户/agent 的证据目录（不创建）。
func (m *EvidenceManager) dir(project, env, agent string) string {
	return filepath.Join(m.cfg.Dir, sanitizeSeg(project), sanitizeSeg(env), sanitizeSeg(agent))
}

// WritePacket 把一个包写入对应 agent 的证据环。未配置证据段时 no-op。
// 懒建 + LRU：环句柄数超过 max_open_rings 时关闭最久未用的环（下次写入
// 重新 New，WritePacket 是同步写，无缓冲丢失风险）。
func (m *EvidenceManager) WritePacket(project, env, agent string, ci gopacket.CaptureInfo, data []byte, now time.Time) {
	if m.cfg.Dir == "" || len(data) == 0 {
		return
	}
	key := evidenceKey(project, env, agent)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	e := m.rings[key]
	if e == nil {
		// 懒建：先腾 LRU 名额再 New（New 失败只告警，丢该包不阻断采集）。
		if err := m.evictLRU(1); err != nil {
			log.Printf("evidence: 关闭最久未用环失败: %v", err)
		}
		r, err := pcapring.New(m.dir(project, env, agent), m.cfg.RingBytes)
		if err != nil {
			log.Printf("evidence: 创建 %s 证据环失败: %v", key, err)
			return
		}
		rate := m.cfg.IngestRateLimitByteSec
		if rate <= 0 {
			rate = 32 << 20
		}
		e = &ringEntry{ring: r, bucket: &byteLimiter{rate: float64(rate), tokens: float64(rate), lastFill: now},
			project: project, env: env, agent: agent}
		m.rings[key] = e
	}
	m.touchLRU(key)
	// 第二道闸门：每 agent 收包限速。超出只丢包（SIP/流统计在 Ingest 里
	// 照常落库），字节计入 rate_limited 指标。
	if !e.bucket.take(len(data), now) {
		metrics.AddEvidenceRateLimited(agent, len(data))
		return
	}
	if err := e.ring.WritePacket(ci, data); err != nil {
		log.Printf("evidence: 写包失败 %s: %v", key, err)
		return
	}
	metrics.AddEvidenceWritten(project, env, agent, len(data)+16)
}

// touchLRU 把 key 移到使用序尾部（调用方持有 m.mu）。
func (m *EvidenceManager) touchLRU(key string) {
	for i, k := range m.lru {
		if k == key {
			m.lru = append(m.lru[:i], m.lru[i+1:]...)
			break
		}
	}
	m.lru = append(m.lru, key)
}

// evictLRU 关闭最久未用的环直到活跃数 < max（调用方持有 m.mu）。
func (m *EvidenceManager) evictLRU(maxFree int) error {
	limit := m.cfg.MaxOpenRings
	if limit <= 0 {
		limit = 16
	}
	for len(m.rings)-len(m.lru) >= 0 && len(m.rings) > 0 && len(m.rings) > limit-maxFree {
		key := m.lru[0]
		m.lru = m.lru[1:]
		if e, ok := m.rings[key]; ok {
			if err := e.ring.Close(); err != nil {
				return err
			}
			delete(m.rings, key)
		}
	}
	return nil
}

// Close 关闭全部活跃环（停机/测试收尾；Windows 下打开的文件不能被删）。
func (m *EvidenceManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for k, e := range m.rings {
		if err := e.ring.Close(); err != nil {
			log.Printf("evidence: 关闭 %s 失败: %v", k, err)
		}
	}
	m.rings = map[string]*ringEntry{}
	m.lru = nil
}

// Shards 返回该租户/agent 的分片路径（存在性由调用方 stat）。供证据页枚举。
func (m *EvidenceManager) Shards(project, env, agent string) [2]string {
	return [2]string{
		filepath.Join(m.dir(project, env, agent), "ring-0.pcap"),
		filepath.Join(m.dir(project, env, agent), "ring-1.pcap"),
	}
}

// ListAgents 枚举证据目录下已有的 (project, env, agent) 三元组。
// 目录结构即索引：dir/<project>/<env>/<agent>/ring-{0,1}.pcap。
func (m *EvidenceManager) ListAgents() ([]EvidenceAgentRef, error) {
	out := []EvidenceAgentRef{}
	projects, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, p := range projects {
		if !p.IsDir() {
			continue
		}
		envs, err := os.ReadDir(filepath.Join(m.cfg.Dir, p.Name()))
		if err != nil {
			continue
		}
		for _, e := range envs {
			if !e.IsDir() {
				continue
			}
			agents, err := os.ReadDir(filepath.Join(m.cfg.Dir, p.Name(), e.Name()))
			if err != nil {
				continue
			}
			for _, a := range agents {
				if !a.IsDir() {
					continue
				}
				out = append(out, EvidenceAgentRef{Project: p.Name(), Env: e.Name(), Agent: a.Name()})
			}
		}
	}
	return out, nil
}

// EvidenceAgentRef 是证据页枚举行。
type EvidenceAgentRef struct {
	Project, Env, Agent string
}

// PurgeEmptyAgents 删除不含任何非空 pcap 分片的空 agent 目录（轮转/限流后
// 可能留下空壳或零字节分片，证据页不再显示幽灵条目）。返回删除的目录数。
func (m *EvidenceManager) PurgeEmptyAgents() int {
	refs, err := m.ListAgents()
	if err != nil {
		return 0
	}
	removed := 0
	for _, ref := range refs {
		dir := m.dir(ref.Project, ref.Env, ref.Agent)
		empty := true
		for _, shard := range []string{"ring-0.pcap", "ring-1.pcap"} {
			if fi, err := os.Stat(filepath.Join(dir, shard)); err == nil && fi.Size() > 24 {
				empty = false // 超过 pcap 全局头大小 = 有数据
				break
			}
		}
		if empty {
			if err := os.Remove(dir); err == nil { // 只删空目录（非空会失败，安全）
				removed++
			}
		}
	}
	return removed
}

// shardFile 返回分片文件句柄；不存在返回 os.ErrNotExist。路径拼接全走
// sanitizeSeg + filepath.Join，且结果必须仍位于证据根下（防目录穿越）。
func (m *EvidenceManager) ShardFile(project, env, agent string, shard int) (*os.File, error) {
	if shard != 0 && shard != 1 {
		return nil, fmt.Errorf("shard 取值非法：%d（可选 0/1）", shard)
	}
	dir := m.dir(project, env, agent)
	// 纵深防御：归一化后的目录必须仍在证据根下（sanitizeSeg 已挡穿越，
	// 这里防未来改动回退）。
	absRoot, err := filepath.Abs(m.cfg.Dir)
	if err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(absDir, absRoot+string(os.PathSeparator)) {
		return nil, fmt.Errorf("证据路径越界：%s", dir)
	}
	return os.Open(filepath.Join(dir, fmt.Sprintf("ring-%d.pcap", shard)))
}
