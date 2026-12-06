package api

import (
	"sync"
	"time"
)

// rateLimiter is a per-IP token bucket plus exponential back-off after
// repeated authentication failures.
type rateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
	fails   map[string]*failure
	lastGC  time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

type failure struct {
	count int
	until time.Time
	last  time.Time
}

const (
	freeFailures = 5
	maxLockout   = 15 * time.Minute
)

func newRateLimiter(rate float64, burst int) *rateLimiter {
	return &rateLimiter{rate: rate, burst: float64(burst), buckets: map[string]*bucket{}, fails: map[string]*failure{}, lastGC: time.Now()}
}

func (l *rateLimiter) gc(now time.Time) {
	if now.Sub(l.lastGC) < time.Minute {
		return
	}
	l.lastGC = now
	for k, b := range l.buckets {
		if now.Sub(b.last) > 5*time.Minute {
			delete(l.buckets, k)
		}
	}
	for k, f := range l.fails {
		if now.Sub(f.last) > time.Hour && now.After(f.until) {
			delete(l.fails, k)
		}
	}
}

func (l *rateLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gc(now)
	b := l.buckets[ip]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rateLimiter) lockedOut(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fails[ip]
	return f != nil && time.Now().Before(f.until)
}

func (l *rateLimiter) fail(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fails[ip]
	if f == nil {
		f = &failure{}
		l.fails[ip] = f
	}
	f.count++
	f.last = now
	if f.count > freeFailures {
		d := time.Second << min(f.count-freeFailures, 10)
		if d > maxLockout {
			d = maxLockout
		}
		f.until = now.Add(d)
	}
}

func (l *rateLimiter) success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}
