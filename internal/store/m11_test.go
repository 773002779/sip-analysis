package store

import (
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/rules"
)

func TestRuleKnowledgeInheritanceOverrideAndDisable(t *testing.T) {
	st, err := Open(t.TempDir() + "/m11.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	// 1. 超管在全局层覆盖内置规则 R-SIG-02（修改级别为严重）并新增全局案例
	gID, err := st.UpsertRuleKB(KBEntry{
		Project:   GlobalProject,
		BuiltinID: "R-SIG-02",
		Severity:  rules.SeverityCritical,
		RootCause: "全局默认根因：中继返回错误码",
		Enabled:   true,
	})
	if err != nil || gID <= 0 {
		t.Fatalf("全局覆盖内置规则失败: id=%d err=%v", gID, err)
	}
	gcID, err := st.UpsertRuleKB(KBEntry{
		Project:     GlobalProject,
		Title:       "全局单通案例",
		Fingerprint: "R-MEDIA-03@natsim→ua-b",
		RootCause:   "全局根因：NAT 映射失效",
		Enabled:     true,
	})
	if err != nil || gcID <= 0 {
		t.Fatalf("全局新增案例失败: id=%d err=%v", gcID, err)
	}

	// 2. 项目 demo 默认继承全局覆盖与全局案例
	items, err := st.ListRuleKnowledge("demo", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var foundBuiltin, foundCase bool
	for _, it := range items {
		if it.BuiltinID == "R-SIG-02" {
			foundBuiltin = true
			if !it.Inherited || it.Severity != rules.SeverityCritical || it.RootCause != "全局默认根因：中继返回错误码" {
				t.Fatalf("项目应继承全局内置覆盖: %+v", it)
			}
		}
		if it.Fingerprint == "R-MEDIA-03@natsim→ua-b" {
			foundCase = true
			if !it.Inherited || it.RootCause != "全局根因：NAT 映射失效" {
				t.Fatalf("项目应继承全局案例: %+v", it)
			}
		}
	}
	if !foundBuiltin || !foundCase {
		t.Fatalf("缺少继承条目: builtin=%v case=%v", foundBuiltin, foundCase)
	}

	// 3. 项目覆盖停用 R-SIG-02 + 覆盖停用全局案例指纹
	pBuiltinID, err := st.UpsertRuleKB(KBEntry{
		Project:   "demo",
		BuiltinID: "R-SIG-02",
		Severity:  rules.SeverityInfo,
		RootCause: "demo 自定义根因",
		Enabled:   false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertRuleKB(KBEntry{
		Project:     "demo",
		Title:       "demo 屏蔽该案例",
		Fingerprint: "R-MEDIA-03@natsim→ua-b",
		RootCause:   "不适用本项目",
		Enabled:     false,
	}); err != nil {
		t.Fatal(err)
	}

	// 运行时覆盖校验：R-SIG-02 在 demo 已停用，在其它项目 proj2 仍继承全局启用
	ovs, err := st.EffectiveBuiltinOverrides("demo")
	if err != nil || ovs["R-SIG-02"].Enabled || ovs["R-SIG-02"].Severity != rules.SeverityInfo {
		t.Fatalf("demo EffectiveBuiltinOverrides=%+v err=%v", ovs, err)
	}
	ovs2, err := st.EffectiveBuiltinOverrides("proj2")
	if err != nil || !ovs2["R-SIG-02"].Enabled || ovs2["R-SIG-02"].Severity != rules.SeverityCritical {
		t.Fatalf("proj2 EffectiveBuiltinOverrides=%+v err=%v", ovs2, err)
	}

	// 案例指纹匹配校验：demo 主动停用后不再回落全局
	hits, err := st.KBByFingerprintEffective("demo", "R-MEDIA-03@natsim→ua-b")
	if err != nil || len(hits) != 0 {
		t.Fatalf("demo 停用案例后不应回落全局: hits=%+v err=%v", hits, err)
	}
	// proj2 未覆盖，继续命中全局案例
	hits2, err := st.KBByFingerprintEffective("proj2", "R-MEDIA-03@natsim→ua-b")
	if err != nil || len(hits2) != 1 || hits2[0].RootCause != "全局根因：NAT 映射失效" {
		t.Fatalf("proj2 应继承全局案例: hits=%+v err=%v", hits2, err)
	}

	// 4. 删除项目覆盖后自动恢复继承全局
	if ok, err := st.DeleteRuleKB("demo", pBuiltinID); err != nil || !ok {
		t.Fatalf("删除项目覆盖失败: ok=%v err=%v", ok, err)
	}
	ovsAfter, _ := st.EffectiveBuiltinOverrides("demo")
	if !ovsAfter["R-SIG-02"].Enabled || ovsAfter["R-SIG-02"].Severity != rules.SeverityCritical {
		t.Fatalf("删除覆盖后应恢复继承全局: %+v", ovsAfter)
	}
}

func TestAgentComponentsBinding(t *testing.T) {
	st, err := Open(t.TempDir() + "/m11-agent.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	now := time.Now().UnixMilli()
	// 单物理 Agent host-prod-01 上报运行态，负责采集 3 个组件
	if err := st.UpsertAgentHeartbeat(AgentHeartbeatRow{
		Project: "demo", Env: "prod", AgentID: "host-prod-01", Host: "node-1",
		Status: "capturing", LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}
	comps := []config.Component{
		{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"10.0.0.10"}, SIPPorts: []int{5060}, AgentID: "host-prod-01"},
		{Name: "freeswitch", Role: config.RoleB2BUA, IPs: []string{"10.0.0.10"}, SIPPorts: []int{5080}, AgentID: "host-prod-01"},
		{Name: "rtpengine", Role: config.RoleMediaRelay, IPs: []string{"10.0.0.11"}, AgentID: "host-prod-01"},
	}
	if err := st.SyncAgentComponentsFromInventory("demo", "prod", comps, now); err != nil {
		t.Fatal(err)
	}
	names, err := st.CollectingComponentNames("demo", "prod", comps, now)
	if err != nil || len(names) != 3 {
		t.Fatalf("单 Agent 托管 3 个组件应全部计为已采集: names=%+v err=%v", names, err)
	}
}
