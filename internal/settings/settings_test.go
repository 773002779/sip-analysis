package settings

import (
	"bytes"
	"errors"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func openSettingsStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// noopDecrypt 占位解密函数：库里没有密钥时不会被调用。
func noopDecrypt(string) (string, error) { return "", nil }

func TestEffectiveAILayers(t *testing.T) {
	st := openSettingsStore(t)
	def := config.AIConfig{Enabled: boolPtr(false), BaseURL: "http://yaml/v1", Model: "m",
		TimeoutMs: 20000, MaxTokens: 1200, Trigger: "uncovered"}
	// 未保存任何覆盖：全部取 YAML 默认。
	ai, err := EffectiveAI(st, "demo", def, noopDecrypt)
	if err != nil || ai.Enabled || ai.BaseURL != "http://yaml/v1" || ai.Model != "m" ||
		ai.TimeoutMs != 20000 || ai.MaxTokens != 1200 || ai.Trigger != "uncovered" || ai.APIKey != "" {
		t.Fatalf("默认值错误: %+v err=%v", ai, err)
	}
	// 全局启用与端点。
	if err := SaveAIOverride(st, ScopeGlobal(), AIOverride{
		Enabled: boolPtr(true), BaseURL: strPtr("http://global/v1"),
	}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	ai, err = EffectiveAI(st, "demo", def, noopDecrypt)
	if err != nil || !ai.Enabled || ai.BaseURL != "http://global/v1" || ai.Model != "m" {
		t.Fatalf("全局覆盖错误: %+v err=%v", ai, err)
	}
	// 项目覆盖字段优先，其余继承全局。
	if err := SaveAIOverride(st, ScopeProject("demo"), AIOverride{
		Model: strPtr("proj-model"),
	}, "pm", 2); err != nil {
		t.Fatal(err)
	}
	ai, err = EffectiveAI(st, "demo", def, noopDecrypt)
	if err != nil || ai.Model != "proj-model" || ai.BaseURL != "http://global/v1" || !ai.Enabled {
		t.Fatalf("项目覆盖错误: %+v err=%v", ai, err)
	}
	// 另一个项目不受影响。
	ai, err = EffectiveAI(st, "test", def, noopDecrypt)
	if err != nil || ai.Model != "m" {
		t.Fatalf("项目覆盖串租户: %+v err=%v", ai, err)
	}
}

// TestEffectiveAISource 每个有效字段都标明取自哪一层（yaml / global / project），
// 键与 GET /api/admin/settings 响应里 ai 对象的键一致；显式的零值也算覆盖。
func TestEffectiveAISource(t *testing.T) {
	st := openSettingsStore(t)
	def := config.AIConfig{Enabled: boolPtr(true), BaseURL: "http://yaml/v1", Model: "yaml-model",
		TimeoutMs: 20000, MaxTokens: 1200, Temperature: 0.2, Trigger: "always"}
	want := map[string]string{"enabled": "yaml", "baseUrl": "yaml", "apiFormat": "yaml", "model": "yaml", "timeoutMs": "yaml",
		"maxTokens": "yaml", "temperature": "yaml", "trigger": "yaml",
		"tokenLimitDay": "yaml", "tokenLimitWeek": "yaml", "tokenLimitMonth": "yaml"}
	check := func(project string, want map[string]string) {
		t.Helper()
		ai, err := EffectiveAI(st, project, def, noopDecrypt)
		if err != nil {
			t.Fatal(err)
		}
		if len(ai.Source) != len(want) {
			t.Fatalf("source 字段数错误: %+v", ai.Source)
		}
		for k, v := range want {
			if ai.Source[k] != v {
				t.Fatalf("project=%s 字段 %s 来源应为 %s，got %q（全部: %+v）", project, k, v, ai.Source[k], ai.Source)
			}
		}
	}
	check("demo", want)
	d10000 := int64(10000)
	if err := SaveAIOverride(st, ScopeGlobal(), AIOverride{BaseURL: strPtr("http://global/v1"), TokenLimitDay: &d10000}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	want["baseUrl"] = SourceGlobal
	want["tokenLimitDay"] = SourceGlobal
	check("demo", want)
	if err := SaveAIOverride(st, ScopeProject("demo"), AIOverride{Model: strPtr("proj-model"),
		Trigger: strPtr("manual"), Temperature: fpPtr(0)}, "pm", 2); err != nil {
		t.Fatal(err)
	}
	want["model"], want["trigger"], want["temperature"] = SourceProject, SourceProject, SourceProject
	check("demo", want)
	// 其它项目只继承全局。
	want["model"], want["trigger"], want["temperature"] = "yaml", "yaml", "yaml"
	check("other", want)
}

// TestEffectiveAIKeyLayers 有效密钥按 项目 → 全局 取值；解密失败的密钥视为未配置：
// 记录告警（带 scope、不含密文）、回落到下一层、不返回错误。
func TestEffectiveAIKeyLayers(t *testing.T) {
	st := openSettingsStore(t)
	def := config.AIConfig{Model: "m", TimeoutMs: 20000, MaxTokens: 1200, Trigger: "uncovered"}
	decrypt := func(enc string) (string, error) {
		if strings.HasSuffix(enc, "bad") {
			return "", errors.New("cipher: message authentication failed")
		}
		return "plain-of-" + enc, nil
	}
	if err := st.PutSetting(ScopeGlobal(), "ai_key", "enc:v1:global", "admin", 1); err != nil {
		t.Fatal(err)
	}
	ai, err := EffectiveAI(st, "demo", def, decrypt)
	if err != nil || ai.APIKey != "plain-of-enc:v1:global" {
		t.Fatalf("应取全局密钥: %+v err=%v", ai, err)
	}
	// 项目密钥优先。
	if err := st.PutSetting(ScopeProject("demo"), "ai_key", "enc:v1:demo", "pm", 2); err != nil {
		t.Fatal(err)
	}
	ai, err = EffectiveAI(st, "demo", def, decrypt)
	if err != nil || ai.APIKey != "plain-of-enc:v1:demo" {
		t.Fatalf("项目密钥应优先: %+v err=%v", ai, err)
	}
	// 项目密钥解密失败：告警、回落全局、不报错、不泄露密文。
	if err := st.PutSetting(ScopeProject("demo"), "ai_key", "enc:v1:bad", "pm", 3); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	ai, err = EffectiveAI(st, "demo", def, decrypt)
	log.SetOutput(prev)
	if err != nil || ai.APIKey != "plain-of-enc:v1:global" {
		t.Fatalf("解密失败应回落全局密钥: %+v err=%v", ai, err)
	}
	if logged := buf.String(); !strings.Contains(logged, "解密模型 Key 失败") || !strings.Contains(logged, ScopeProject("demo")) {
		t.Fatalf("解密失败应记录带 scope 的告警: %q", logged)
	}
	if strings.Contains(buf.String(), "enc:v1:bad") {
		t.Fatalf("告警不得泄露密文: %q", buf.String())
	}
	// 只有一层密钥且解密失败：视为未配置，仍不返回错误。
	if err := st.PutSetting(ScopeGlobal(), "ai_key", "enc:v1:bad", "admin", 4); err != nil {
		t.Fatal(err)
	}
	ai, err = EffectiveAI(st, "other", def, decrypt)
	if err != nil || ai.APIKey != "" {
		t.Fatalf("解密失败的密钥应视为未配置: %+v err=%v", ai, err)
	}
	// 全局密钥解密失败时，项目自己的可用密钥不受影响。
	if err := st.PutSetting(ScopeProject("demo"), "ai_key", "enc:v1:demo", "pm", 5); err != nil {
		t.Fatal(err)
	}
	ai, err = EffectiveAI(st, "demo", def, decrypt)
	if err != nil || ai.APIKey != "plain-of-enc:v1:demo" {
		t.Fatalf("项目密钥不应受全局影响: %+v err=%v", ai, err)
	}
}

// TestLoadAIOverride 保存后能原样读回（未设置的字段保持 nil = 继承）；未保存时
// ok=false；库中 JSON 损坏时返回错误，而不是静默当成未配置。
func TestLoadAIOverride(t *testing.T) {
	st := openSettingsStore(t)
	if _, ok, err := LoadAIOverride(st, ScopeProject("demo")); err != nil || ok {
		t.Fatalf("未保存应 ok=false: ok=%v err=%v", ok, err)
	}
	if err := SaveAIOverride(st, ScopeGlobal(), AIOverride{Enabled: boolPtr(false), Model: strPtr("m")}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	ov, ok, err := LoadAIOverride(st, ScopeGlobal())
	if err != nil || !ok || ov.Enabled == nil || *ov.Enabled || ov.Model == nil || *ov.Model != "m" ||
		ov.BaseURL != nil || ov.TimeoutMs != nil || ov.MaxTokens != nil || ov.Temperature != nil || ov.Trigger != nil {
		t.Fatalf("读回错误: %+v ok=%v err=%v", ov, ok, err)
	}
	if err := st.PutSetting(ScopeGlobal(), "ai", "{not json", "x", 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAIOverride(st, ScopeGlobal()); err == nil {
		t.Fatal("损坏的 ai JSON 应报错")
	}
}

// TestAIOverrideValidate 校验只针对已设置的字段；非法值在保存入口被拒绝。
func TestAIOverrideValidate(t *testing.T) {
	ip := func(v int) *int { return &v }
	fp := func(v float64) *float64 { return &v }
	for name, ov := range map[string]AIOverride{
		"base_url 非 http": {BaseURL: strPtr("ftp://x/v1")},
		"base_url 无 host": {BaseURL: strPtr("http://")},
		"model 为空":        {Model: strPtr("  ")},
		"api_format 非法":   {APIFormat: strPtr("gemini")},
		"timeout 过小":      {TimeoutMs: ip(999)},
		"timeout 过大":      {TimeoutMs: ip(300001)},
		"max_tokens 负数":   {MaxTokens: ip(-1)},
		"max_tokens 过大":   {MaxTokens: ip(32001)},
		"temperature 越界":  {Temperature: fp(2.5)},
		"trigger 非法":      {Trigger: strPtr("sometimes")},
	} {
		if err := ov.Validate(); err == nil {
			t.Fatalf("%s 应被拒绝", name)
		}
	}
	ok := AIOverride{BaseURL: strPtr("http://127.0.0.1:18081/v1"), Model: strPtr("m"),
		APIFormat: strPtr("anthropic"),
		TimeoutMs: ip(20000), MaxTokens: ip(1200), Temperature: fp(0), Trigger: strPtr("uncovered")}
	if err := ok.Validate(); err != nil {
		t.Fatalf("合法覆盖应通过: %v", err)
	}
	// 空覆盖与边界值合法：全部字段 nil 表示清除覆盖；上下边界都接受。
	if err := (AIOverride{}).Validate(); err != nil {
		t.Fatalf("空覆盖应通过: %v", err)
	}
	for _, ov := range []AIOverride{
		{TimeoutMs: ip(1000)}, {TimeoutMs: ip(300000)}, {MaxTokens: ip(0)}, {MaxTokens: ip(32000)},
		{Temperature: fp(2)}, {Trigger: strPtr("manual")}, {Trigger: strPtr("always")},
		{BaseURL: strPtr(" https://api.example.com/v1 ")},
	} {
		if err := ov.Validate(); err != nil {
			t.Fatalf("边界值 %+v 应通过: %v", ov, err)
		}
	}
	st := openSettingsStore(t)
	if err := SaveAIOverride(st, ScopeGlobal(), AIOverride{Trigger: strPtr("sometimes")}, "admin", 1); err == nil {
		t.Fatal("保存非法覆盖应被拒绝")
	}
	// 被拒绝的保存不得落库。
	if _, exists, err := st.GetSetting(ScopeGlobal(), "ai"); err != nil || exists {
		t.Fatalf("非法覆盖不应写入: exists=%v err=%v", exists, err)
	}
}

func TestEffectiveRetention(t *testing.T) {
	st := openSettingsStore(t)
	if d, err := EffectiveRetention(st, "demo", 7); err != nil || d != 7 {
		t.Fatalf("默认保留天数错误: %d err=%v", d, err)
	}
	if err := st.PutSetting(ScopeProject("demo"), "retention_days", "30", "pm", 1); err != nil {
		t.Fatal(err)
	}
	if d, _ := EffectiveRetention(st, "demo", 7); d != 30 {
		t.Fatalf("项目保留天数错误: %d", d)
	}
	if _, err := EffectiveRetention(st, "test", 7); err != nil {
		t.Fatal(err)
	}
	if d, err := EffectiveRetention(st, "test", 7); err != nil || d != 7 {
		t.Fatalf("其它项目应仍用默认值: %d err=%v", d, err)
	}
	// 全局 scope 的 retention_days 不参与生效（只认项目设置）。
	if err := st.PutSetting(ScopeGlobal(), "retention_days", "90", "admin", 2); err != nil {
		t.Fatal(err)
	}
	if d, _ := EffectiveRetention(st, "test", 7); d != 7 {
		t.Fatalf("全局 retention_days 不应生效: %d", d)
	}
	// 库中值非法（历史数据/手工写入）→ 报错，而不是静默换成默认值；上限之内（含边界）有效。
	for _, bad := range []string{"0", "-3", "abc", "", "36501", "999999999"} {
		if err := st.PutSetting(ScopeProject("bad"), "retention_days", bad, "pm", 3); err != nil {
			t.Fatal(err)
		}
		if _, err := EffectiveRetention(st, "bad", 7); err == nil {
			t.Fatalf("非法保留天数 %q 应报错", bad)
		}
	}
	if err := st.PutSetting(ScopeProject("max"), "retention_days", strconv.Itoa(MaxRetentionDays), "pm", 4); err != nil {
		t.Fatal(err)
	}
	if d, err := EffectiveRetention(st, "max", 7); err != nil || d != MaxRetentionDays {
		t.Fatalf("上限值应有效: %d err=%v", d, err)
	}
}

// TestAPIKeySet 只看项目或全局是否录入了密钥（不解密）；空值不算。
func TestAPIKeySet(t *testing.T) {
	st := openSettingsStore(t)
	if set, err := APIKeySet(st, "demo"); err != nil || set {
		t.Fatalf("未录入应 false: set=%v err=%v", set, err)
	}
	if err := st.PutSetting(ScopeGlobal(), "ai_key", "enc:v1:global", "admin", 1); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"demo", "other"} {
		if set, err := APIKeySet(st, p); err != nil || !set {
			t.Fatalf("全局密钥应对 %s 生效: set=%v err=%v", p, set, err)
		}
	}
	if err := st.DeleteSetting(ScopeGlobal(), "ai_key"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting(ScopeProject("demo"), "ai_key", "enc:v1:demo", "pm", 2); err != nil {
		t.Fatal(err)
	}
	if set, err := APIKeySet(st, "demo"); err != nil || !set {
		t.Fatalf("项目密钥应生效: set=%v err=%v", set, err)
	}
	if set, err := APIKeySet(st, "other"); err != nil || set {
		t.Fatalf("项目密钥不应影响其它项目: set=%v err=%v", set, err)
	}
	if err := st.PutSetting(ScopeProject("empty"), "ai_key", "", "pm", 3); err != nil {
		t.Fatal(err)
	}
	if set, err := APIKeySet(st, "empty"); err != nil || set {
		t.Fatalf("空密钥不算已录入: set=%v err=%v", set, err)
	}
}

func boolPtr(b bool) *bool     { return &b }
func strPtr(s string) *string  { return &s }
func fpPtr(v float64) *float64 { return &v }

// TestEffectiveAIYAMLDefaults YAML 未设置 enabled（nil）时 AI 视为关闭——
// 这是「不显式启用就不调用模型」的安全默认值；没有任何覆盖时全部字段取
// YAML 值、来源标为 yaml。
func TestEffectiveAIYAMLDefaults(t *testing.T) {
	st := openSettingsStore(t)
	ai, err := EffectiveAI(st, "demo", config.AIConfig{BaseURL: "http://yaml/v1", Model: "m"}, noopDecrypt)
	if err != nil || ai.Enabled || ai.BaseURL != "http://yaml/v1" || ai.Model != "m" || ai.APIKey != "" {
		t.Fatalf("YAML 默认值错误: %+v err=%v", ai, err)
	}
	if len(ai.Source) != len(aiSourceKeys) {
		t.Fatalf("来源键集合错误: %v", ai.Source)
	}
	for _, k := range aiSourceKeys {
		if ai.Source[k] != SourceYAML {
			t.Fatalf("无覆盖时字段 %s 的来源应为 yaml: %v", k, ai.Source)
		}
	}
	// 显式 enabled=true 才启用。
	on := true
	if ai, err := EffectiveAI(st, "demo", config.AIConfig{Enabled: &on}, noopDecrypt); err != nil || !ai.Enabled {
		t.Fatalf("YAML enabled=true 应启用: %+v err=%v", ai, err)
	}
}

// TestAIClientConfigAndValidate 覆盖 ClientConfig（转 config.AIConfig + 明文 Key）
// 与 Validate（启用时的最低可用性校验），以及解密失败视为未配置的回落。
func TestAIClientConfigAndValidate(t *testing.T) {
	st := openSettingsStore(t)
	on := true
	def := config.AIConfig{Enabled: &on, BaseURL: "http://yaml/v1", Model: "yaml-model",
		TimeoutMs: 5000, MaxTokens: 100, Temperature: 0, Trigger: "uncovered"}
	a, err := EffectiveAI(st, "demo", def, func(string) (string, error) { return "", errors.New("no key") })
	if err != nil || a.BaseURL != "http://yaml/v1" {
		t.Fatalf("应回落 YAML 默认: %+v err=%v", a, err)
	}
	cfg, key := a.ClientConfig()
	if cfg.BaseURL != "http://yaml/v1" || cfg.Model != "yaml-model" || key != "" || cfg.Enabled == nil || !*cfg.Enabled {
		t.Fatalf("ClientConfig 错误: %+v key=%q", cfg, key)
	}
	// 解密失败：密钥视为未配置，不影响其它字段。
	enc := "enc:broken"
	st.PutSetting(ScopeGlobal(), "ai_key", enc, "admin", 1)
	a, err = EffectiveAI(st, "demo", def, func(s string) (string, error) { return "", errors.New("bad master key") })
	if err != nil || a.APIKey != "" {
		t.Fatalf("解密失败应视为未配置: %+v err=%v", a, err)
	}
	// 有效配置校验。
	if err := a.Validate(); err != nil {
		t.Fatalf("合法配置应通过: %v", err)
	}
	bad := AI{Enabled: true, BaseURL: "", Model: "m", TimeoutMs: 1000}
	if err := bad.Validate(); err == nil {
		t.Fatal("启用时缺 base_url 应报错")
	}
	bad = AI{Enabled: true, BaseURL: "http://x/v1", Model: "m", TimeoutMs: 0}
	if err := bad.Validate(); err == nil {
		t.Fatal("启用时缺 timeout_ms 应报错")
	}
	if err := (AI{Enabled: false}).Validate(); err != nil {
		t.Fatalf("未启用时不应校验: %v", err)
	}
}
