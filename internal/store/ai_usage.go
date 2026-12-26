package store

import "time"

// AIUsageSummary 是某一统计窗口内的大模型 Token 消耗汇总。
type AIUsageSummary struct {
	PromptTokens     int64 `json:"promptTokens"`
	CompletionTokens int64 `json:"completionTokens"`
	TotalTokens      int64 `json:"totalTokens"`
	Calls            int64 `json:"calls"`
}

// AIUsagePeriods 汇总一个项目在今日 / 本周 / 本月 / 历史累计四个维度的 Token 消耗。
type AIUsagePeriods struct {
	Day   AIUsageSummary `json:"day"`
	Week  AIUsageSummary `json:"week"`
	Month AIUsageSummary `json:"month"`
	Total AIUsageSummary `json:"total"`
}

// RecordAIUsage 记录一次实际大模型调用的 Token 消耗：写入 ai_token_usage 流水，
// 并同步回写 ai_jobs 上该通话的 token 字段与模型名。
func (s *Store) RecordAIUsage(project, callID, model string, promptTokens, completionTokens, totalTokens int64, now int64) error {
	if totalTokens <= 0 && (promptTokens > 0 || completionTokens > 0) {
		totalTokens = promptTokens + completionTokens
	}
	if _, err := s.db.Exec(`INSERT INTO ai_token_usage(project,call_id,model,prompt_tokens,completion_tokens,total_tokens,created_at)
		VALUES(?,?,?,?,?,?,?)`,
		defaultTenant(project), callID, model, promptTokens, completionTokens, totalTokens, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE ai_jobs SET prompt_tokens=?, completion_tokens=?, total_tokens=?, model=? WHERE call_id=?`,
		promptTokens, completionTokens, totalTokens, model, callID)
	return err
}

// SumProjectAIUsage 统计项目在本地时区的今日 / 本周（周一 00:00 起）/ 本月（1 日 00:00 起）
// 以及历史累计 Token 消耗。project 为空时统计全部项目合计。
func (s *Store) SumProjectAIUsage(project string, now time.Time) (AIUsagePeriods, error) {
	loc := now.Location()
	y, m, d := now.Date()
	dayStart := time.Date(y, m, d, 0, 0, 0, 0, loc).UnixMilli()

	// 本周一 00:00（Go: Sunday=0, Monday=1 .. Saturday=6）
	wd := int(now.Weekday())
	if wd == 0 {
		wd = 7
	}
	weekStart := time.Date(y, m, d-(wd-1), 0, 0, 0, 0, loc).UnixMilli()
	monthStart := time.Date(y, m, 1, 0, 0, 0, 0, loc).UnixMilli()

	var out AIUsagePeriods
	var err error
	if out.Day, err = s.sumAIUsageSince(project, dayStart); err != nil {
		return out, err
	}
	if out.Week, err = s.sumAIUsageSince(project, weekStart); err != nil {
		return out, err
	}
	if out.Month, err = s.sumAIUsageSince(project, monthStart); err != nil {
		return out, err
	}
	if out.Total, err = s.sumAIUsageSince(project, 0); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Store) sumAIUsageSince(project string, sinceMs int64) (AIUsageSummary, error) {
	q := `SELECT COALESCE(SUM(prompt_tokens),0), COALESCE(SUM(completion_tokens),0),
		COALESCE(SUM(total_tokens),0), COUNT(*)
		FROM ai_token_usage WHERE 1=1`
	var args []any
	if project != "" {
		q += " AND project=?"
		args = append(args, project)
	}
	if sinceMs > 0 {
		q += " AND created_at>=?"
		args = append(args, sinceMs)
	}
	var sum AIUsageSummary
	err := s.db.QueryRow(q, args...).Scan(&sum.PromptTokens, &sum.CompletionTokens, &sum.TotalTokens, &sum.Calls)
	return sum, err
}

// ResetProjectAIUsage 清空该项目的 Token 消耗流水（管理台显式操作）。
func (s *Store) ResetProjectAIUsage(project string) error {
	_, err := s.db.Exec(`DELETE FROM ai_token_usage WHERE project=?`, defaultTenant(project))
	return err
}
