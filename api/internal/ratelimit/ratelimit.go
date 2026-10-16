// Package ratelimit is an in-memory token-bucket limiter keyed by arbitrary strings
// (client IP, hashed e-mail, user ID, tenant ID, API key ID).
//
// It is per-process. With a single API instance (v1 scale) that is exact; with several instances the
// effective limit is multiplied by the instance count, so the account lockout in the database remains
// the authoritative brute-force control. The key space is capped so random keys cannot exhaust memory;
// when full, unknown keys are denied (fail closed) after stale entries are evicted.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter allows `burst` events immediately and then `rate` events per second per key.
type Limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	maxKeys int
	buckets map[string]*bucket
	now     func() time.Time
}

// New creates a limiter. rate is tokens per second, burst the bucket size, maxKeys the memory cap.
func New(rate, burst float64, maxKeys int) *Limiter {
	return &Limiter{rate: rate, burst: burst, maxKeys: maxKeys, buckets: make(map[string]*bucket), now: time.Now}
}

// Allow consumes one token for key. When denied it returns how long until a token is available.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evictLocked(now)
			if len(l.buckets) >= l.maxKeys {
				return false, time.Second
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return false, wait
}

// evictLocked drops buckets that have refilled completely (they carry no information).
func (l *Limiter) evictLocked(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}

// Len returns the number of tracked keys (for tests and metrics).
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
