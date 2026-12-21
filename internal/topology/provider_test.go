package topology

import (
	"errors"
	"testing"

	"siptrace/internal/config"
)

// TestInventoryProviderEnvOverrideAndFallback 覆盖三个口径：
// 未配置环境回落 YAML 全局清单、已配置环境用 env_configs 覆盖、
// 覆盖后旧全局 IP 不再命中；Invalidate 失效缓存后按新清单重新加载。
func TestInventoryProviderEnvOverrideAndFallback(t *testing.T) {
	fallback := []config.Component{{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.20.0.10"}}}
	env := map[string][]config.Component{
		"test/stage": {{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.30.0.10"}}},
	}
	loader := func(project, e string) ([]config.Component, bool, error) {
		comps, ok := env[project+"/"+e]
		return comps, ok, nil
	}
	p := NewInventoryProvider(loader, fallback)

	if got := p.For("demo", "lab").NodeID("172.20.0.10"); got != "kamailio" {
		t.Fatalf("未配置环境应回落 YAML 清单，got %q", got)
	}
	if got := p.For("test", "stage").NodeID("172.30.0.10"); got != "kamailio" {
		t.Fatalf("环境清单未生效，got %q", got)
	}
	if got := p.For("test", "stage").NodeID("172.20.0.10"); got != "172.20.0.10" {
		t.Fatalf("环境覆盖后不应再使用全局 IP，got %q", got)
	}

	// 覆盖后失效缓存，下一次读取新清单。
	env["test/stage"] = []config.Component{{Name: "fs", Role: config.RoleB2BUA, IPs: []string{"172.30.0.20"}}}
	p.Invalidate("test", "stage")
	if got := p.For("test", "stage").NodeID("172.30.0.20"); got != "fs" {
		t.Fatalf("Invalidate 后未重新加载，got %q", got)
	}
}

// TestInventoryProviderLoaderErrorNotCached 读库失败回落全局清单且不缓存：
// loader 恢复后下一次 For 能读到新清单（错误不能被固化进缓存）。
func TestInventoryProviderLoaderErrorNotCached(t *testing.T) {
	fallback := []config.Component{{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.20.0.10"}}}
	broken := true
	loaded := false
	p := NewInventoryProvider(func(project, env string) ([]config.Component, bool, error) {
		if broken {
			return nil, false, errBoom
		}
		loaded = true
		return []config.Component{{Name: "fs", Role: config.RoleB2BUA, IPs: []string{"172.30.0.20"}}}, true, nil
	}, fallback)

	// 读库失败：回落全局清单（IP 节点不阻断），且不缓存。
	if got := p.For("test", "stage").NodeID("172.20.0.10"); got != "kamailio" {
		t.Fatalf("读库失败应回落全局清单，got %q", got)
	}
	broken = false
	if got := p.For("test", "stage").NodeID("172.30.0.20"); got != "fs" {
		t.Fatalf("loader 恢复后应读到新清单（错误未被缓存），got %q", got)
	}
	if !loaded {
		t.Fatalf("缓存未命中时必须重新调用 loader")
	}
}

// errBoom 是测试用读库错误。
var errBoom = errors.New("读库失败")
