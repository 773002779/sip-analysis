// Package settings 读取运行时设置（保留天数、AI 配置、模型密钥），并按
// 项目 → 全局 → server.yaml 默认 逐字段合并出有效配置。
//
// 设置存于 settings 表：scope 为 global 或 project:<name>。AI 覆盖是一段 JSON
// （指针字段，缺省 = 继承上一层）；模型密钥由调用方用主密钥加密后存入 ai_key，
// 本包只负责取出密文交给 decrypt，任何路径都不记录密文或明文。
package settings

import (
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"strconv"
	"strings"

	"siptrace/internal/ai"
	"siptrace/internal/config"
	"siptrace/internal/store"
)

// 设置项的键（scope 见 ScopeGlobal / ScopeProject）。
const (
	keyAI        = "ai"
	keyAIKey     = "ai_key"
	keyRetention = "retention_days"
)

// 有效值的来源层级（AI.Source 的取值）。
const (
	SourceYAML    = "yaml"
	SourceGlobal  = "global"
	SourceProject = "project"
)

// MaxRetentionDays 是保留天数上限（100 年）。清理截止时间用 time.Duration 计算，
// 天数超过 106751 时乘法溢出成负数，截止时间落到未来，会清空整个项目的数据；
// 写入口与 EffectiveRetention 都按这个上限拒绝。
const MaxRetentionDays = 36500

// MaxTokenLimit 是按天/按周/按月 Token 上限允许配置的最大值（防误填溢出）。
const MaxTokenLimit int64 = 1_000_000_000

// AIOverride 是可持久化的 AI 配置覆盖（指针字段：nil=继承）。
type AIOverride struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	BaseURL         *string  `json:"base_url,omitempty"`
	APIFormat       *string  `json:"api_format,omitempty"` // openai | anthropic
	Model           *string  `json:"model,omitempty"`
	TimeoutMs       *int     `json:"timeout_ms,omitempty"`
	MaxTokens       *int     `json:"max_tokens,omitempty"`
	Temperature     *float64 `json:"temperature,omitempty"`
	Trigger         *string  `json:"trigger,omitempty"`
	TokenLimitDay   *int64   `json:"token_limit_day,omitempty"`
	TokenLimitWeek  *int64   `json:"token_limit_week,omitempty"`
	TokenLimitMonth *int64   `json:"token_limit_month,omitempty"`
}

// Validate 校验 AI 覆盖值（只检查已设置的字段）；非法值在保存时拒绝，
// 避免把端点/模型配错导致后续诊断任务全部失败。
func (ov AIOverride) Validate() error {
	if ov.BaseURL != nil {
		u, err := url.Parse(strings.TrimSpace(*ov.BaseURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("base_url 必须是 http(s) 地址")
		}
	}
	if ov.APIFormat != nil {
		switch strings.ToLower(strings.TrimSpace(*ov.APIFormat)) {
		case "openai", "anthropic":
		default:
			return errors.New("api_format 须为 openai 或 anthropic")
		}
	}
	if ov.Model != nil && strings.TrimSpace(*ov.Model) == "" {
		return errors.New("model 不能为空")
	}
	if ov.TimeoutMs != nil && (*ov.TimeoutMs < 1000 || *ov.TimeoutMs > 300000) {
		return errors.New("timeout_ms 须在 1000 到 300000 之间")
	}
	if ov.MaxTokens != nil && (*ov.MaxTokens < 0 || *ov.MaxTokens > 32000) {
		return errors.New("max_tokens 须在 0 到 32000 之间")
	}
	if ov.Temperature != nil && (*ov.Temperature < 0 || *ov.Temperature > 2) {
		return errors.New("temperature 须在 0 到 2 之间")
	}
	if ov.Trigger != nil {
		switch *ov.Trigger {
		case "manual", "uncovered", "always":
		default:
			return errors.New("trigger 须为 manual、uncovered 或 always")
		}
	}
	for name, v := range map[string]*int64{
		"token_limit_day":   ov.TokenLimitDay,
		"token_limit_week":  ov.TokenLimitWeek,
		"token_limit_month": ov.TokenLimitMonth,
	} {
		if v != nil && (*v < 0 || *v > MaxTokenLimit) {
			return errors.New(name + " 须在 0 到 1000000000 之间")
		}
	}
	return nil
}

// AI 是合并后的有效配置。
type AI struct {
	Enabled         bool
	BaseURL         string
	APIFormat       string // openai（默认）| anthropic
	Model           string
	APIKey          string // 解密后的有效明文：只用于构造 AI 客户端，不得写入响应/日志/审计
	APIKeyEnv       string // 密钥环境变量名（YAML 透传；库中无 Key 时客户端回落 os.Getenv）
	TimeoutMs       int
	MaxTokens       int
	Temperature     float64
	Trigger         string
	TokenLimitDay   int64
	TokenLimitWeek  int64
	TokenLimitMonth int64
	// Source 记录除 APIKey 外每个字段取自哪一层（SourceYAML/SourceGlobal/SourceProject），
	// 键与 GET /api/admin/settings 响应里 ai 对象的键一致。
	Source map[string]string
}

// aiSourceKeys 固定 Source 的键集合与顺序。
var aiSourceKeys = []string{
	"enabled", "baseUrl", "apiFormat", "model", "timeoutMs", "maxTokens", "temperature", "trigger",
	"tokenLimitDay", "tokenLimitWeek", "tokenLimitMonth",
}

func ScopeGlobal() string                { return "global" }
func ScopeProject(project string) string { return "project:" + project }

// LoadAIOverride 读取某 scope 的 AI 覆盖；不存在时 ok=false。
func LoadAIOverride(st *store.Store, scope string) (AIOverride, bool, error) {
	raw, ok, err := st.GetSetting(scope, keyAI)
	if err != nil || !ok {
		return AIOverride{}, false, err
	}
	var ov AIOverride
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return AIOverride{}, false, err
	}
	return ov, true, nil
}

// SaveAIOverride 保存某 scope 的 AI 覆盖（整体替换）；非法值拒绝保存。
func SaveAIOverride(st *store.Store, scope string, ov AIOverride, updatedBy string, now int64) error {
	if err := ov.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(ov)
	if err != nil {
		return err
	}
	return st.PutSetting(scope, keyAI, string(b), updatedBy, now)
}

// EffectiveAI 按 项目 → 全局 → YAML 默认 逐字段合并，并解密项目/全局密钥。
// 有效密钥取 项目 ai_key → 全局 ai_key（与是否存在 ai 覆盖无关）；解密失败的密钥
// 视为未配置并告警，回落到上一层。
func EffectiveAI(st *store.Store, project string, def config.AIConfig, decrypt func(string) (string, error)) (AI, error) {
	return effectiveAIIn(st, def, decrypt,
		aiLayer{scope: ScopeGlobal(), src: SourceGlobal},
		aiLayer{scope: ScopeProject(project), src: SourceProject})
}

// EffectiveAIGlobal 返回全局层的有效 AI 配置（YAML 默认 + 全局覆盖 + 全局密钥），
// 供「测试可用性」在全局 scope 下合成待测配置。
func EffectiveAIGlobal(st *store.Store, def config.AIConfig, decrypt func(string) (string, error)) (AI, error) {
	return effectiveAIIn(st, def, decrypt, aiLayer{scope: ScopeGlobal(), src: SourceGlobal})
}

// aiLayer 是一次合并的 scope 与来源层标注。
type aiLayer struct{ scope, src string }

func effectiveAIIn(st *store.Store, def config.AIConfig, decrypt func(string) (string, error), layers ...aiLayer) (AI, error) {
	out := AI{
		Enabled:         def.Enabled != nil && *def.Enabled,
		BaseURL:         def.BaseURL,
		APIFormat:       ai.NormalizeFormat(def.APIFormat),
		Model:           def.Model,
		APIKeyEnv:       def.APIKeyEnv,
		TimeoutMs:       def.TimeoutMs,
		MaxTokens:       def.MaxTokens,
		Temperature:     def.Temperature,
		Trigger:         def.Trigger,
		TokenLimitDay:   def.TokenLimitDay,
		TokenLimitWeek:  def.TokenLimitWeek,
		TokenLimitMonth: def.TokenLimitMonth,
		Source:          make(map[string]string, len(aiSourceKeys)),
	}
	for _, k := range aiSourceKeys {
		out.Source[k] = SourceYAML
	}
	for _, layer := range layers {
		ov, ok, err := LoadAIOverride(st, layer.scope)
		if err != nil {
			return AI{}, err
		}
		if ok {
			apply(&out, ov, layer.src)
		}
		enc, ok, err := st.GetSetting(layer.scope, keyAIKey)
		if err != nil {
			return AI{}, err
		}
		if !ok || enc == "" {
			continue
		}
		plain, err := decrypt(enc)
		if err != nil {
			log.Printf("解密模型 Key 失败（scope=%s），该 Key 视为未配置: %v", layer.scope, err)
			continue
		}
		if plain != "" {
			out.APIKey = plain
		}
	}
	return out, nil
}

// ClientConfig 把有效 AI 配置转成 AI 客户端所需的 config.AIConfig 与明文密钥。
func (a AI) ClientConfig() (config.AIConfig, string) {
	on := a.Enabled
	return config.AIConfig{Enabled: &on, BaseURL: a.BaseURL, APIFormat: a.APIFormat, Model: a.Model,
		APIKeyEnv:      a.APIKeyEnv, // 库中无解密 Key 时客户端按它回落环境变量
		TimeoutMs:      a.TimeoutMs, MaxTokens: a.MaxTokens, Temperature: a.Temperature,
		Trigger: a.Trigger, TokenLimitDay: a.TokenLimitDay, TokenLimitWeek: a.TokenLimitWeek,
		TokenLimitMonth: a.TokenLimitMonth}, a.APIKey
}

// Validate 检查启用状态下的有效配置是否足够调用模型。
func (a AI) Validate() error {
	if !a.Enabled {
		return nil
	}
	if a.BaseURL == "" || a.Model == "" {
		return errors.New("AI 配置缺少 base_url 或 model")
	}
	if a.TimeoutMs <= 0 {
		return errors.New("AI 配置缺少 timeout_ms")
	}
	return nil
}

// apply 把已设置（非 nil）的覆盖字段写到有效配置上，并记录来源。
func apply(out *AI, ov AIOverride, src string) {
	if ov.Enabled != nil {
		out.Enabled, out.Source["enabled"] = *ov.Enabled, src
	}
	if ov.BaseURL != nil {
		out.BaseURL, out.Source["baseUrl"] = *ov.BaseURL, src
	}
	if ov.APIFormat != nil {
		out.APIFormat, out.Source["apiFormat"] = ai.NormalizeFormat(*ov.APIFormat), src
	}
	if ov.Model != nil {
		out.Model, out.Source["model"] = *ov.Model, src
	}
	if ov.TimeoutMs != nil {
		out.TimeoutMs, out.Source["timeoutMs"] = *ov.TimeoutMs, src
	}
	if ov.MaxTokens != nil {
		out.MaxTokens, out.Source["maxTokens"] = *ov.MaxTokens, src
	}
	if ov.Temperature != nil {
		out.Temperature, out.Source["temperature"] = *ov.Temperature, src
	}
	if ov.Trigger != nil {
		out.Trigger, out.Source["trigger"] = *ov.Trigger, src
	}
	if ov.TokenLimitDay != nil {
		out.TokenLimitDay, out.Source["tokenLimitDay"] = *ov.TokenLimitDay, src
	}
	if ov.TokenLimitWeek != nil {
		out.TokenLimitWeek, out.Source["tokenLimitWeek"] = *ov.TokenLimitWeek, src
	}
	if ov.TokenLimitMonth != nil {
		out.TokenLimitMonth, out.Source["tokenLimitMonth"] = *ov.TokenLimitMonth, src
	}
}

// APIKeySet 判断项目或全局是否录入了模型 Key（只看是否存有密文，不解密）。
func APIKeySet(st *store.Store, project string) (bool, error) {
	for _, scope := range []string{ScopeProject(project), ScopeGlobal()} {
		enc, ok, err := st.GetSetting(scope, keyAIKey)
		if err != nil {
			return false, err
		}
		if ok && enc != "" {
			return true, nil
		}
	}
	return false, nil
}

// EffectiveRetention 返回项目保留天数：项目设置 → YAML 默认。
// 只认项目设置（全局 scope 的 retention_days 不生效）；库中值非法或超过
// MaxRetentionDays 时报错，由调用方决定回落默认值还是拒绝。
func EffectiveRetention(st *store.Store, project string, defDays int) (int, error) {
	raw, ok, err := st.GetSetting(ScopeProject(project), keyRetention)
	if err != nil || !ok {
		return defDays, err
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxRetentionDays {
		return 0, errors.New("项目保留天数非法")
	}
	return n, nil
}
