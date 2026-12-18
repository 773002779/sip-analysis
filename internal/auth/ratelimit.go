package auth

import (
	"sync"
	"time"
)

// maxKeys 是登录限流表的条目上限：达到后每次写入先清理已过窗口的条目，
// 防止被随机用户名刷 key 把内存撑大。
const maxKeys = 10000

// LoginLimiter 是内存登录限流：同 username|ip 在窗口内失败 5 次后拒绝。
type LoginLimiter struct {
	mu      sync.Mutex
	fails   map[string]*failState
	window  time.Duration
	maxFail int
}

type failState struct {
	count int
	start time.Time
}

func NewLoginLimiter() *LoginLimiter {
	return &LoginLimiter{fails: map[string]*failState{}, window: 5 * time.Minute, maxFail: 5}
}

// Blocked 返回该 key 是否已被限流。
func (l *LoginLimiter) Blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.fails[key]
	if !ok {
		return false
	}
	if now.Sub(st.start) >= l.window {
		delete(l.fails, key)
		return false
	}
	return st.count >= l.maxFail
}

// Fail 记一次失败；表满时先清掉已过窗口的条目再写入。
func (l *LoginLimiter) Fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.fails) >= maxKeys {
		for k, st := range l.fails {
			if now.Sub(st.start) >= l.window {
				delete(l.fails, k)
			}
		}
	}
	st, ok := l.fails[key]
	if !ok || now.Sub(st.start) >= l.window {
		l.fails[key] = &failState{count: 1, start: now}
		return
	}
	st.count++
}

// Reset 清零该 key 的失败计数（登录成功时调用）。
func (l *LoginLimiter) Reset(key string) {
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}
