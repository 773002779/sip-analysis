package web

import (
	"sync"
	"time"
)

// AnalyzeLimiter 是公开 AI 诊断接口的内存限流：每 IP 每分钟 PerMinute 次、
// 每小时 PerHour 次。单实例部署足够（与登录限流同一取舍）。
type AnalyzeLimiter struct {
	mu        sync.Mutex
	hits      map[string][]time.Time // ip → 近一小时的触发时间（升序）
	PerMinute int
	PerHour   int
}

func NewAnalyzeLimiter() *AnalyzeLimiter {
	return &AnalyzeLimiter{hits: map[string][]time.Time{}, PerMinute: 10, PerHour: 60}
}

// Allow 记录并判断该 IP 此刻是否允许再触发一次。
func (l *AnalyzeLimiter) Allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.prune(ip, now)
	if len(ts) >= l.PerHour {
		return false
	}
	recent := 0
	for i := len(ts) - 1; i >= 0 && now.Sub(ts[i]) < time.Minute; i-- {
		recent++
	}
	if recent >= l.PerMinute {
		return false
	}
	l.hits[ip] = append(ts, now)
	return true
}

// prune 丢掉一小时前的时间戳；没有记录的 IP 从表里移除，防止表被历史 IP 撑大。
func (l *AnalyzeLimiter) prune(ip string, now time.Time) []time.Time {
	old := l.hits[ip]
	out := old[:0]
	for _, t := range old {
		if now.Sub(t) < time.Hour {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		delete(l.hits, ip)
		return nil
	}
	l.hits[ip] = out
	return out
}
