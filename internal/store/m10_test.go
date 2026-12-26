package store

import (
	"testing"
	"time"
)

func TestAIUsagePeriodsAndReset(t *testing.T) {
	st := openTestStore(t)
	loc := time.Local
	// 选定一个周三：2026-12-23 15:00:00（同周一 2026-12-21 00:00 起算本周，同月 2026-12-01 00:00 起算本月）
	now := time.Date(2026, 12, 23, 15, 0, 0, 0, loc)

	// 上月记录（不计入本月/本周/本日，仅计入 Total）
	if err := st.RecordAIUsage("p1", "c-prev-month", "gpt", 100, 50, 150, time.Date(2026, 11, 30, 23, 59, 0, 0, loc).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// 本月初记录（计入本月与 Total，不计入本周/本日）
	if err := st.RecordAIUsage("p1", "c-prev-week", "gpt", 200, 100, 300, time.Date(2026, 12, 10, 10, 0, 0, 0, loc).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// 本周二记录（计入本周/本月/Total，不计入本日）
	if err := st.RecordAIUsage("p1", "c-yesterday", "gpt", 300, 150, 450, time.Date(2026, 12, 22, 12, 0, 0, 0, loc).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// 今日记录两条（计入全部窗口）
	if err := st.RecordAIUsage("p1", "c-today-1", "gpt", 400, 200, 600, time.Date(2026, 12, 23, 9, 0, 0, 0, loc).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAIUsage("p1", "c-today-2", "gpt", 500, 250, 750, time.Date(2026, 12, 23, 14, 0, 0, 0, loc).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	// 其它项目隔离记录
	if err := st.RecordAIUsage("p2", "c-other", "gpt", 999, 999, 1998, now.UnixMilli()); err != nil {
		t.Fatal(err)
	}

	got, err := st.SumProjectAIUsage("p1", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Day.TotalTokens != 1350 || got.Day.Calls != 2 || got.Day.PromptTokens != 900 || got.Day.CompletionTokens != 450 {
		t.Fatalf("Day=%+v", got.Day)
	}
	if got.Week.TotalTokens != 1800 || got.Week.Calls != 3 {
		t.Fatalf("Week=%+v", got.Week)
	}
	if got.Month.TotalTokens != 2100 || got.Month.Calls != 4 {
		t.Fatalf("Month=%+v", got.Month)
	}
	if got.Total.TotalTokens != 2250 || got.Total.Calls != 5 {
		t.Fatalf("Total=%+v", got.Total)
	}

	if err := st.ResetProjectAIUsage("p1"); err != nil {
		t.Fatal(err)
	}
	after, err := st.SumProjectAIUsage("p1", now)
	if err != nil {
		t.Fatal(err)
	}
	if after.Total.TotalTokens != 0 || after.Day.TotalTokens != 0 {
		t.Fatalf("清零失败：%+v", after)
	}
	// p2 不受影响
	p2, err := st.SumProjectAIUsage("p2", now)
	if err != nil || p2.Day.TotalTokens != 1998 {
		t.Fatalf("p2 被误清：%+v err=%v", p2, err)
	}
}

func TestAIJobActiveSyncAndStaleReset(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	if err := st.UpsertCall(CallRow{CallID: "c-sync", Project: "default", Env: "default", StartedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAIJob("c-sync", "h1", "", now); err != nil {
		t.Fatal(err)
	}
	c, _, err := st.CallDetail("c-sync")
	if err != nil || c.AIStatus != "queued" {
		t.Fatalf("入队后 calls.ai_status=%q, want queued", c.AIStatus)
	}
	cid, _, ok, err := st.TakeAIJob(now + 1)
	if err != nil || !ok || cid != "c-sync" {
		t.Fatalf("TakeAIJob=%q ok=%v err=%v", cid, ok, err)
	}
	c, _, _ = st.CallDetail("c-sync")
	if c.AIStatus != "running" {
		t.Fatalf("认领后 calls.ai_status=%q, want running", c.AIStatus)
	}
	// 记录 token 用量并验证 GetAIJob 返回完整字段
	if err := st.RecordAIUsage("default", "c-sync", "claude-sonnet", 123, 45, 168, now+2); err != nil {
		t.Fatal(err)
	}
	info, ok, err := st.GetAIJob("c-sync")
	if err != nil || !ok || info.TotalTokens != 168 || info.Model != "claude-sonnet" {
		t.Fatalf("GetAIJob=%+v ok=%v err=%v", info, ok, err)
	}
	// 模拟进程崩溃重启，ResetStaleRunningAIJobs 清理僵死任务
	n, err := st.ResetStaleRunningAIJobs(now + 3)
	if err != nil || n != 1 {
		t.Fatalf("ResetStaleRunningAIJobs n=%d err=%v", n, err)
	}
	c, _, _ = st.CallDetail("c-sync")
	if c.AIStatus != "error" {
		t.Fatalf("重启清理后 calls.ai_status=%q, want error", c.AIStatus)
	}
	info, _, _ = st.GetAIJob("c-sync")
	if info.Status != "error" || info.Error == "" {
		t.Fatalf("重启清理后 job=%+v", info)
	}
}

func TestAgentHeartbeatOverrideAndReassign(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	if err := st.UpsertAgentHeartbeat(AgentHeartbeatRow{
		Project: "default", Env: "default", AgentID: "fs-1", Host: "node-1",
		Iface: "eth0", BPF: "udp", Status: "capturing", StatusDetail: "",
		LocalIPs: `["172.20.0.20"]`, DetectedJSON: `[{"ip":"172.20.0.20","name":"freeswitch","role":"b2bua","ports":[5060]}]`,
		StartedAt: now - 1000, Version: "m10", LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}

	// 控制台改归属到 projA/prod
	oldP, oldE, err := st.ReassignAgent("fs-1", "projA", "prod", "admin", now+10)
	if err != nil || oldP != "default" || oldE != "default" {
		t.Fatalf("ReassignAgent old=%s/%s err=%v", oldP, oldE, err)
	}
	ovP, ovE, ok, err := st.GetAgentOverride("fs-1")
	if err != nil || !ok || ovP != "projA" || ovE != "prod" {
		t.Fatalf("GetAgentOverride=%s/%s ok=%v err=%v", ovP, ovE, ok, err)
	}
	// 旧租户下应已移除，新租户下保留运行态
	oldList, _ := st.ListAgentsByTenant("default", "default")
	if len(oldList) != 0 {
		t.Fatalf("旧租户残留：%+v", oldList)
	}
	newList, err := st.ListAgentsByTenant("projA", "prod")
	if err != nil || len(newList) != 1 || newList[0].Iface != "eth0" || newList[0].Status != "capturing" {
		t.Fatalf("新租户缺失或字段丢失：%+v err=%v", newList, err)
	}
}

func TestBumpKBHitsIncludesGlobalEffective(t *testing.T) {
	st := openTestStore(t)
	fp := "R-MEDIA-03@natsim→ua-b"
	gid, err := st.InsertKB(KBEntry{Project: GlobalProject, Fingerprint: fp, RuleIDs: []string{"R-MEDIA-03"}, Segment: "natsim→ua-b", RootCause: "全局根因", CreatedAt: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BumpKBHits("projA", fp); err != nil {
		t.Fatal(err)
	}
	hits, err := st.KBByFingerprintEffective("projA", fp)
	if err != nil || len(hits) != 1 || hits[0].ID != gid || hits[0].HitCount != 1 {
		t.Fatalf("全局命中计数未递增：%+v err=%v", hits, err)
	}
}
