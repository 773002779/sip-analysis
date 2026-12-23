// bucket.go：字节级令牌桶（M8 双闸门限流共用）。
// agent 出口闸门与 server 收包闸门是同一语义的两处实例化：按字节扣令牌，
// 不足即拒绝（该批包不上送/不落盘，SIP 与流统计不受影响）。
package agent

import (
	"sync"
	"time"
)

// byteBucket 是按字节计的令牌桶：速率 rate 字节/秒，容量 = rate（突发上限 1 秒）。
type byteBucket struct {
	mu       sync.Mutex
	rate     float64
	tokens   float64
	lastFill time.Time
}

func newByteBucket(rate int64, now time.Time) *byteBucket {
	r := float64(rate)
	if r <= 0 {
		r = 1 // 防零速率：配置校验已挡非正数，这里兜底
	}
	return &byteBucket{rate: r, tokens: r, lastFill: now}
}

// take 按字节数扣令牌；不足返回 false（整批拒绝，不做部分扣减——部分扣减会
// 让限流边界抖动且毫无收益：包只能整包上送或不送）。
func (b *byteBucket) take(n int, now time.Time) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	elapsed := now.Sub(b.lastFill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
		b.lastFill = now
	}
	if b.tokens >= float64(n) {
		b.tokens -= float64(n)
		return true
	}
	return false
}
