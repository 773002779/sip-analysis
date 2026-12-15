// Package ai 是 OpenAI 兼容的根因分析客户端：prompt 只携带结构化元数据
// （组件清单、规则结论、媒体腿/RTP 统计、信令时间线），不携带音频/pcap
// 载荷；密钥只从环境变量读取，绝不写配置文件或日志；超时内单次重试。
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

// Client 是 OpenAI 兼容 /chat/completions 客户端（协议兼容，非官方 SDK）。
type Client struct {
	cfg  config.AIConfig
	key  string // 从 APIKeyEnv 环境变量读到的密钥，可为空（内网 mock 端点）
	http *http.Client
}

// NewClient 构造客户端；密钥只在此处从环境变量读取一次。
func NewClient(cfg config.AIConfig) *Client {
	key := ""
	if env := cfg.APIKeyEnv; env != "" {
		key = os.Getenv(env)
	}
	return &Client{
		cfg:  cfg,
		key:  key,
		http: &http.Client{Timeout: time.Duration(cfg.TimeoutMs) * time.Millisecond},
	}
}

// chatMessage / chatRequest / chatResponse 是协议的最小子集。
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
type chatRequest struct {
	Model         string        `json:"model"`
	Messages      []chatMessage `json:"messages"`
	Temperature   float64       `json:"temperature"`
	MaxTokens     int           `json:"max_tokens"`
	RespFormat    *respFormat   `json:"response_format,omitempty"`
	Stream        bool          `json:"stream"`
}
type respFormat struct {
	Type string `json:"type"`
}
type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Complete 调一次对话补全：返回首个 choice 的 content。
// 5xx/网络错误重试一次（总最多两次），4xx 不重试（配置/鉴权问题重试无意义）。
func (c *Client) Complete(ctx context.Context, system, user string) (string, error) {
	body := chatRequest{
		Model: c.cfg.Model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Temperature: c.cfg.Temperature,
		MaxTokens:   c.cfg.MaxTokens,
		Stream:      false,
	}
	if c.cfg.MaxTokens > 0 {
		body.RespFormat = &respFormat{Type: "json_object"} // 支持的端点会强制 JSON 输出
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	url := strings.TrimRight(c.cfg.BaseURL, "/") + "/chat/completions"
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select { // 重试前尊重取消
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if c.key != "" {
			req.Header.Set("Authorization", "Bearer "+c.key) // 密钥不进日志
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue // 传输错误：重试一次
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("AI 端点返回 %d", resp.StatusCode)
			continue // 服务端错误：重试一次
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("AI 端点返回 %d: %s", resp.StatusCode, truncate(string(data), 200))
		}
		var cr chatResponse
		if err := json.Unmarshal(data, &cr); err != nil {
			return "", fmt.Errorf("AI 端点响应解析失败: %w", err)
		}
		if cr.Error != nil && cr.Error.Message != "" {
			return "", fmt.Errorf("AI 端点错误: %s", cr.Error.Message)
		}
		if len(cr.Choices) == 0 || cr.Choices[0].Message.Content == "" {
			return "", fmt.Errorf("AI 端点响应缺少 choices[0].message.content")
		}
		return cr.Choices[0].Message.Content, nil
	}
	return "", lastErr
}

// Diagnosis 是 AI 根因结论（严格校验后的结构）。
type Diagnosis struct {
	RootCause  string   `json:"root_cause"`
	Segment    string   `json:"segment,omitempty"`
	Component  string   `json:"component,omitempty"`
	Confidence float64  `json:"confidence"`
	Problem    bool     `json:"problem"`
	Chain      []string `json:"chain,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
	NextSteps  []string `json:"next_steps,omitempty"`
}

// Parse 严格解析模型输出：剥掉可能的 ```json 围栏后必须为 JSON 对象，
// root_cause 非空、confidence 在 0..1。
func Parse(content string) (Diagnosis, error) {
	s := strings.TrimSpace(content)
	if i := strings.Index(s, "```"); i >= 0 { // LLM 常见围栏：剥掉取中间 JSON
		rest := strings.TrimPrefix(s[i:], "```")
		rest = strings.TrimPrefix(rest, "json")
		if j := strings.LastIndex(rest, "```"); j >= 0 {
			rest = rest[:j]
		}
		s = strings.TrimSpace(rest)
	}
	var d Diagnosis
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return Diagnosis{}, fmt.Errorf("AI 输出不是合法 JSON: %w", err)
	}
	if strings.TrimSpace(d.RootCause) == "" {
		return Diagnosis{}, fmt.Errorf("AI 输出缺少 root_cause")
	}
	if d.Confidence < 0 || d.Confidence > 1 {
		return Diagnosis{}, fmt.Errorf("AI 输出 confidence 越界: %v", d.Confidence)
	}
	return d, nil
}

// PromptInput 是构建 prompt 所需的全部观测（来自同一 B2BUA 组的合并）。
// Symptom 是用户报告的故障现象（症状驱动再诊断时非空）：作为额外线索
// 与历史观测一并交给模型。
type PromptInput struct {
	Call       store.CallRow
	Msgs       []store.MsgRow
	Legs       []store.LegRow
	Streams    []store.StreamRow
	Findings   []store.FindingRow
	Components []config.Component
	Symptom    string
}

// BuildPrompt 生成 system/user 两条消息：角色 + 输出 schema 固定，
// user 是通话的结构化摘要。字段全部为元数据，不含媒体载荷。
func BuildPrompt(in PromptInput) (system, user string) {
	system = `你是 SIP/VoIP 通信网络的故障诊断专家。你会收到一次通话的结构化观测数据：
组件清单、内置规则诊断结论、SDP 媒体腿、RTP 流统计、SIP 信令时间线。
若用户报告了故障现象，请把现象与观测互相对照：解释现象能否由观测解释、
指向哪个组件/链路段；观测与现象矛盾时如实指出。
请基于这些元数据推理这次通话异常的根因（如定位到哪个组件/链路段、什么机理、
下一步如何验证），不要编造观测里不存在的事实。
只输出一个 JSON 对象（不要多余文字），字段：
{"root_cause": "一句话根因", "segment": "组件段，如 a→b，无则空串",
 "component": "责任组件名，无则空串", "confidence": 0到1的小数,
 "problem": true/false（是否构成通话故障）,
 "chain": ["症状→机理→影响" 的因果链各环节],
 "evidence": ["支撑该结论的观测事实"],
 "next_steps": ["验证/修复的具体动作"]}`

	var b strings.Builder
	c := in.Call
	fmt.Fprintf(&b, "通话 %s：from=%s to=%s 状态=%s 问题=%v 起止=%d..%d\n",
		c.CallID, c.From, c.To, c.State, c.HasProblem, c.StartedAt, c.EndedAt)

	if in.Symptom != "" {
		fmt.Fprintf(&b, "用户报告的故障现象（人工输入，作为诊断线索）：%s\n", in.Symptom)
	}

	if len(in.Components) > 0 {
		b.WriteString("组件清单：")
		for _, comp := range in.Components {
			fmt.Fprintf(&b, "%s(%s)=%s ", comp.Name, comp.Role, strings.Join(comp.IPs, ","))
		}
		b.WriteString("\n")
	}

	if len(in.Findings) > 0 {
		b.WriteString("内置规则诊断结论：\n")
		for _, f := range in.Findings {
			fmt.Fprintf(&b, "  [%s] %s seg=%s hop=%s problem=%v 置信度=%.2f %s\n",
				f.Severity, f.RuleID, f.Segment, f.Hop, f.Problem, f.Confidence, f.Text)
		}
	}

	if len(in.Legs) > 0 {
		b.WriteString("媒体腿（SDP）：\n")
		for _, l := range in.Legs {
			fmt.Fprintf(&b, "  hop=%s %s↔%s codec=%s direction=%s\n",
				l.Hop, l.LocalEP, l.RemoteEP, l.Codec, l.Direction)
		}
	}

	if len(in.Streams) > 0 {
		b.WriteString("RTP 流统计：\n")
		for _, s := range in.Streams {
			loss := "n/a"
			if s.Packets > 0 {
				loss = strconv.FormatFloat(float64(s.Lost)*100/float64(s.Packets), 'f', 1, 64) + "%"
			}
			fmt.Fprintf(&b, "  hop=%s %s:%d→%s:%d 包=%d 丢包=%s 重排=%d 最大抖动=%.1fms\n",
				s.Hop, s.SrcIP, s.SrcPort, s.DstIP, s.DstPort, s.Packets, loss, s.Reordered, s.MaxJitterMs)
		}
	}

	if len(in.Msgs) > 0 {
		sort.SliceStable(in.Msgs, func(i, j int) bool { return in.Msgs[i].Ts < in.Msgs[j].Ts })
		base := in.Msgs[0].Ts
		b.WriteString("信令时间线（相对起始毫秒）：\n")
		for i, m := range in.Msgs {
			if i >= 80 {
				fmt.Fprintf(&b, "  …（其余 %d 条略）\n", len(in.Msgs)-i)
				break
			}
			label := m.Method
			if !m.IsRequest && m.Status != "" {
				label = m.Status
			}
			fmt.Fprintf(&b, "  +%dms %s %s→%s\n", m.Ts-base, label, m.SrcIP, m.Hop)
		}
	}

	b.WriteString("请给出根因 JSON。")
	return system, b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
