package topology

import (
	"sync"

	"siptrace/internal/config"
)

// ComponentLoader 返回某环境的组件清单；ok=false 表示未配置、应继承全局。
type ComponentLoader func(project, env string) ([]config.Component, bool, error)

// InventoryProvider 按 (project, env) 解析组件清单并缓存。
// 读库失败时回落全局清单：宁可展示 IP 节点，也不阻断收尾。
type InventoryProvider struct {
	loader   ComponentLoader
	fallback []config.Component

	mu    sync.RWMutex
	cache map[string]*Inventory
}

// NewInventoryProvider 构造清单提供者；fallback 是 server.yaml 的全局清单
// （环境未配置覆盖时的回落值）。loader 为 nil 时永远使用 fallback。
func NewInventoryProvider(loader ComponentLoader, fallback []config.Component) *InventoryProvider {
	return &InventoryProvider{loader: loader, fallback: fallback, cache: map[string]*Inventory{}}
}

// For 返回该 (project, env) 的组件清单索引：命中缓存直接返回，未命中先查
// loader（环境覆盖），再回落全局清单。loader 出错的清单不缓存——
// 下一次 For 会重试读库，错误不会被固化成“永远回落全局”。
func (p *InventoryProvider) For(project, env string) *Inventory {
	key := project + "\x1f" + env
	p.mu.RLock()
	inv := p.cache[key]
	p.mu.RUnlock()
	if inv != nil {
		return inv
	}
	comps := p.fallback
	cacheable := true
	if p.loader != nil {
		got, ok, err := p.loader(project, env)
		switch {
		case err != nil:
			cacheable = false // 读库失败不缓存，下次重试
		case ok:
			comps = got
		}
	}
	inv = NewInventory(comps)
	if !cacheable {
		return inv
	}
	p.mu.Lock()
	p.cache[key] = inv
	p.mu.Unlock()
	return inv
}

// Invalidate 失效某环境的清单缓存（环境清单被管理台更新后调用）。
func (p *InventoryProvider) Invalidate(project, env string) {
	p.mu.Lock()
	delete(p.cache, project+"\x1f"+env)
	p.mu.Unlock()
}
