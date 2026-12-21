package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// TestAdminEnvComponents 环境组件清单管理：未配置时继承全局（components 是空数组而非
// null，并附全局清单供「从全局默认复制」用）；项目管理员只能改自己项目的环境（越权 404
// 且不落库）；保存/删除后清单缓存立即失效；空清单、非法组件、非法环境名、非法请求体一律
// 400 且不落库；删除恢复继承（重复删除仍 200）；保存与清除都留审计。
func TestAdminEnvComponents(t *testing.T) {
	cfg := settingsConfig()
	cfg.Topology.Components = []config.Component{{Name: "kam", Role: "sip-proxy", IPs: []string{"10.0.0.1"}}}
	var st *store.Store
	var inv *topology.InventoryProvider
	srv, opened, _, pw := newAdminTestEnv(t, cfg, func(o *Options) {
		// 与生产相同的解析顺序：先读环境覆盖，没有再回落全局。loader 只在 st 赋值之后才会被调用。
		inv = topology.NewInventoryProvider(func(project, env string) ([]config.Component, bool, error) {
			ec, ok, err := st.GetEnvConfig(project, env)
			return ec.Components, ok, err
		}, cfg.Topology.Components)
		o.Inventories = inv
	})
	st = opened
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")

	get := func(h *httptest.Server, token, path string) map[string]any {
		t.Helper()
		resp, out := doJSON(t, h, "GET", path, token, nil, false)
		if resp.StatusCode != 200 {
			t.Fatalf("读取环境组件失败 %s: %d %v", path, resp.StatusCode, out)
		}
		return out
	}
	// listOf 取响应里的数组字段：缺失或 null 一律失败（前端直接遍历，不能是 null）。
	listOf := func(out map[string]any, key string) []any {
		t.Helper()
		v, ok := out[key].([]any)
		if !ok {
			t.Fatalf("%s 应为数组而非 %v: %v", key, out[key], out)
		}
		return v
	}
	// auditRows 返回某项目下指定动作的审计行。
	auditRows := func(project, action string) []store.AuditRow {
		t.Helper()
		rows, err := st.ListAudit(project, 100)
		if err != nil {
			t.Fatal(err)
		}
		var hits []store.AuditRow
		for _, row := range rows {
			if row.Action == action {
				hits = append(hits, row)
			}
		}
		return hits
	}
	auditHas := func(project, action, target, detail, username string) bool {
		t.Helper()
		for _, row := range auditRows(project, action) {
			if row.Target == target && row.Detail == detail &&
				row.Username == username && row.IP != "" {
				return true
			}
		}
		return false
	}

	const (
		lab   = "/api/admin/envs/demo/lab/components"
		other = "/api/admin/envs/other/lab/components"
	)
	stage := map[string]any{"components": []map[string]any{
		{"name": "kam-stage", "role": "sip-proxy", "ips": []string{"172.30.0.10"}},
	}}

	// 1) 未配置：继承全局；components 是空数组而非 null；globalComponents 是全局清单。
	// 此时的清单缓存按全局建立（kam-stage 不存在）。
	got := get(srv, super, lab)
	if got["project"] != "demo" || got["env"] != "lab" || got["inherited"] != true {
		t.Fatalf("未配置时应继承全局: %v", got)
	}
	if c := listOf(got, "components"); len(c) != 0 {
		t.Fatalf("未配置时 components 应为空数组: %v", c)
	}
	if g := listOf(got, "globalComponents"); len(g) != 1 || g[0].(map[string]any)["Name"] != "kam" {
		t.Fatalf("globalComponents 应为全局清单: %v", g)
	}
	if _, ok := inv.For("demo", "lab").ComponentByName("kam-stage"); ok {
		t.Fatal("未配置时清单缓存应使用全局清单")
	}

	// 2) 匿名一律 401；缺 CSRF 头的写请求 403。
	for _, rt := range []struct{ method, path string }{{"GET", lab}, {"PUT", lab}, {"DELETE", lab}} {
		var body any
		if rt.method != "GET" {
			body = map[string]any{}
		}
		if resp, _ := doJSON(t, srv, rt.method, rt.path, "", body, rt.method != "GET"); resp.StatusCode != 401 {
			t.Fatalf("匿名 %s 应 401: %d", rt.method, resp.StatusCode)
		}
	}
	for _, m := range []string{"PUT", "DELETE"} {
		if resp, _ := doJSON(t, srv, m, lab, super, map[string]any{}, false); resp.StatusCode != 403 {
			t.Fatalf("缺 CSRF 头的 %s 应 403: %d", m, resp.StatusCode)
		}
	}

	// 3) 非法输入 400（错误说明指向被拒的原因），请求体上限 1MB；都不落库。
	for _, tc := range []struct {
		name, path string
		body       any
		want       string
	}{
		{"空清单", lab, map[string]any{"components": []map[string]any{}}, "不能为空"},
		{"缺少 components", lab, map[string]any{}, "不能为空"},
		{"非法 IP", lab, map[string]any{"components": []map[string]any{{"name": "x", "ips": []string{"bad"}}}}, "IP"},
		{"role 非法", lab, map[string]any{"components": []map[string]any{{"name": "x", "role": "gateway"}}}, "role"},
		{"非法环境名", "/api/admin/envs/demo/bad%20env/components", stage, "env"},
		{"非法项目名", "/api/admin/envs/bad%20proj/lab/components", stage, "project"},
		{"请求体不是 JSON", lab, "not-json", "请求体非法"},
	} {
		resp, out := doJSON(t, srv, "PUT", tc.path, super, tc.body, true)
		errMsg, _ := out["error"].(string)
		if resp.StatusCode != 400 || !strings.Contains(errMsg, tc.want) {
			t.Fatalf("%s 应 400 且说明提到 %q: %d %v", tc.name, tc.want, resp.StatusCode, out)
		}
	}
	if code, raw := doRaw(t, srv, "PUT", lab, super, map[string]any{
		"components": []map[string]any{{"name": "pad", "ips": []string{"10.9.9.9"}}},
		"pad":        strings.Repeat("a", (1<<20)+16),
	}, true); code != 400 {
		t.Fatalf("超过 1MB 的请求体应 400: %d %s", code, raw)
	}
	if _, ok, _ := st.GetEnvConfig("demo", "lab"); ok {
		t.Fatal("非法请求不得写入清单")
	}
	// 被拒绝的请求不写审计。
	if n := len(auditRows("demo", "env.components.save")); n != 0 {
		t.Fatalf("被拒绝的请求不应写审计，got %d 行", n)
	}

	// 4) 项目管理员保存本项目环境；读回覆盖；清单缓存立即改用新清单。
	if resp, out := doJSON(t, srv, "PUT", lab, pm, stage, true); resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("项目管理员保存环境组件失败: %d %v", resp.StatusCode, out)
	}
	got = get(srv, pm, lab)
	updatedAt, _ := got["updatedAt"].(float64)
	if got["project"] != "demo" || got["env"] != "lab" || got["inherited"] != false ||
		got["updatedBy"] != "pm" || updatedAt <= 0 {
		t.Fatalf("保存后应读到覆盖: %v", got)
	}
	c := listOf(got, "components")
	if len(c) != 1 {
		t.Fatalf("保存后应读到 1 个组件: %v", c)
	}
	cp := c[0].(map[string]any)
	ips, _ := cp["IPs"].([]any)
	if cp["Name"] != "kam-stage" || cp["Role"] != "sip-proxy" || len(ips) != 1 || ips[0] != "172.30.0.10" {
		t.Fatalf("读回的组件内容错误: %v", cp)
	}
	// globalComponents 始终是全局清单，不随环境覆盖变化。
	if g := listOf(got, "globalComponents"); len(g) != 1 || g[0].(map[string]any)["Name"] != "kam" {
		t.Fatalf("有覆盖时 globalComponents 仍应是全局清单: %v", g)
	}
	if cp, ok := inv.For("demo", "lab").ComponentByName("kam-stage"); !ok || cp.Role != "sip-proxy" ||
		len(cp.IPs) != 1 || cp.IPs[0] != "172.30.0.10" {
		t.Fatalf("保存后清单缓存应立即使用新清单: ok=%v cp=%+v", ok, cp)
	}
	// updatedBy 是最后修改人，不是当前查看者。
	if got := get(srv, super, lab); got["updatedBy"] != "pm" {
		t.Fatalf("updatedBy 应是最后修改人而非查看者: %v", got)
	}

	// 5) 越权：项目管理员对其它项目的 GET/PUT/DELETE 一律 404，库里没有写入。
	for _, rt := range []struct {
		method, path string
		body         any
	}{{"GET", other, nil}, {"PUT", other, stage}, {"DELETE", other, nil}} {
		if resp, out := doJSON(t, srv, rt.method, rt.path, pm, rt.body, rt.method != "GET"); resp.StatusCode != 404 {
			t.Fatalf("项目管理员 %s %s 应 404: %d %v", rt.method, rt.path, resp.StatusCode, out)
		}
	}
	if _, ok, _ := st.GetEnvConfig("other", "lab"); ok {
		t.Fatal("越权请求不得写入其它项目的清单")
	}
	// 被拒的越权请求也不进其它项目的审计。
	if n := len(auditRows("other", "env.components.save")) + len(auditRows("other", "env.components.clear")); n != 0 {
		t.Fatalf("被拒绝的越权请求不应写审计，got %d 行", n)
	}

	// 6) 审计：保存动作记在目标项目下，带目标与组件条数。
	if !auditHas("demo", "env.components.save", "demo/lab", `{"components":1}`, "pm") {
		t.Fatal("审计应记录环境组件保存")
	}

	// 7) 超管可以给任意项目保存。
	if resp, out := doJSON(t, srv, "PUT", other, super, stage, true); resp.StatusCode != 200 {
		t.Fatalf("超管保存其它项目环境组件失败: %d %v", resp.StatusCode, out)
	}
	if got := get(srv, super, other); got["inherited"] != false || got["updatedBy"] != "admin" ||
		len(listOf(got, "components")) != 1 {
		t.Fatalf("超管保存后应读到其它项目的覆盖: %v", got)
	}
	if ec, ok, _ := st.GetEnvConfig("other", "lab"); !ok || len(ec.Components) != 1 {
		t.Fatalf("其它项目的覆盖未落库: ok=%v", ok)
	}
	if !auditHas("other", "env.components.save", "other/lab", `{"components":1}`, "admin") {
		t.Fatal("超管的保存应记在目标项目的审计下")
	}

	// 8) 删除覆盖：恢复继承，库里的记录消失，清单缓存随之回落全局；不影响其它环境。
	if resp, out := doJSON(t, srv, "DELETE", lab, pm, nil, true); resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("删除环境组件失败: %d %v", resp.StatusCode, out)
	}
	got = get(srv, pm, lab)
	if got["inherited"] != true || len(listOf(got, "components")) != 0 || got["updatedBy"] != "" {
		t.Fatalf("删除后应恢复继承全局: %v", got)
	}
	if _, ok, _ := st.GetEnvConfig("demo", "lab"); ok {
		t.Fatal("删除后库里不应再有该环境的覆盖")
	}
	if _, ok := inv.For("demo", "lab").ComponentByName("kam-stage"); ok {
		t.Fatal("删除后清单缓存应回落全局清单")
	}
	if got := get(srv, super, other); got["inherited"] != false {
		t.Fatalf("删除只应影响指定的环境: %v", got)
	}
	if !auditHas("demo", "env.components.clear", "demo/lab", "{}", "pm") {
		t.Fatal("审计应记录环境组件清除")
	}
	// 没有覆盖时删除仍 200；超管可以删除任意项目的覆盖。
	for _, tc := range []struct {
		token, path string
	}{{pm, lab}, {super, other}} {
		if resp, out := doJSON(t, srv, "DELETE", tc.path, tc.token, nil, true); resp.StatusCode != 200 {
			t.Fatalf("重复删除 %s 仍应 200: %d %v", tc.path, resp.StatusCode, out)
		}
	}
	if got := get(srv, super, other); got["inherited"] != true {
		t.Fatalf("超管删除后应恢复继承全局: %v", got)
	}

	// 9) 没有全局清单、也没接清单提供者时：globalComponents 是空数组（非 null），保存与删除照常。
	srv2, st2, _, pw2 := newAdminTestEnv(t, settingsConfig())
	super2 := superLogin(t, srv2, pw2)
	if g := listOf(get(srv2, super2, lab), "globalComponents"); len(g) != 0 {
		t.Fatalf("未配置全局清单时 globalComponents 应为空数组: %v", g)
	}
	if resp, out := doJSON(t, srv2, "PUT", lab, super2, stage, true); resp.StatusCode != 200 {
		t.Fatalf("未接入清单提供者时保存应成功: %d %v", resp.StatusCode, out)
	}
	if ec, ok, _ := st2.GetEnvConfig("demo", "lab"); !ok || len(ec.Components) != 1 {
		t.Fatalf("未接入清单提供者时也应落库: ok=%v", ok)
	}
	if resp, out := doJSON(t, srv2, "DELETE", lab, super2, nil, true); resp.StatusCode != 200 {
		t.Fatalf("未接入清单提供者时删除应成功: %d %v", resp.StatusCode, out)
	}
	if _, ok, _ := st2.GetEnvConfig("demo", "lab"); ok {
		t.Fatal("删除后库里不应再有该环境的覆盖")
	}
}
