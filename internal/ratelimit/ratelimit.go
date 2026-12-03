// Package ratelimit implements §7.4: per-pod in-process
// limiters with the documented conservative defaults. Documented global
// limits = per-pod limit × expected replicas; no shared limiter store
// — durable enforcement stays quota- and revocation-based (§5.5).
package ratelimit

import (
	"sync"
	"time"
)

// Class is one §7.4 rate class: sustained requests per minute plus burst
// capacity (a token bucket — the burst column is the bucket size).
type Class struct {
	Name      string
	PerMinute int
	Burst     int
}

// The §7.4 class table. Webhooks is per subscription (:test deliveries);
// its wiring lands with the webhook surface.
var (
	Auth            = Class{"auth", 10, 20}
	Default         = Class{"default", 600, 1200}
	WorkspaceWrites = Class{"workspace-writes", 120, 120}
	Webhooks        = Class{"webhooks", 5, 5}
)

// Stream concurrency caps (§7.4 streams row: 10 per token, 2 per IP
// unauthenticated) — a semaphore, not a rate; wired at the SSE/WS
// endpoints.
const (
	StreamsPerToken    = 10
	StreamsPerIPUnauth = 2
)

// Headers carries the RateLimit-* response-header values.
type Headers struct {
	Limit     int
	Remaining int
	ResetSecs int
}

type bucket struct {
	tokens float64
	at     time.Time
	seen   time.Time
}

// Limiter is a per-pod token-bucket set keyed per class. Buckets are
// evicted after 10 idle minutes so key churn (IP spray, credential spray)
// cannot grow the map unboundedly.
type Limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

// New builds an empty limiter.
func New() *Limiter {
	return &Limiter{buckets: map[string]*bucket{}, lastSweep: time.Now()}
}

// Allow spends one token from the class bucket for key, reporting the
// RateLimit-* header values and the retry delay in seconds when denied.
func (l *Limiter) Allow(class Class, key string) (bool, Headers, int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)

	refill := time.Minute / time.Duration(class.PerMinute)
	b, ok := l.buckets[class.Name+"|"+key]
	if !ok {
		b = &bucket{tokens: float64(class.Burst), at: now, seen: now}
		l.buckets[class.Name+"|"+key] = b
	} else if now.After(b.at) {
		b.tokens = min(float64(class.Burst), b.tokens+now.Sub(b.at).Seconds()/refill.Seconds())
		b.at = now
	}
	b.seen = now
	if b.tokens >= 1 {
		b.tokens--
		return true, Headers{Limit: class.PerMinute, Remaining: int(b.tokens),
			ResetSecs: resetSecs(b.tokens, refill)}, 0
	}
	return false, Headers{Limit: class.PerMinute, Remaining: 0,
		ResetSecs: int((1 - b.tokens) * refill.Seconds())}, retrySecs((1 - b.tokens) * refill.Seconds())
}

func retrySecs(s float64) int {
	if s < 1 {
		return 1
	}
	return int(s)
}

// Refund returns one token: the spec reading of "authenticated
// session creation carries a higher per-token allowance" — a successful
// session exchange never consumes the unauthenticated-attempt budget.
func (l *Limiter) Refund(class Class, key string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[class.Name+"|"+key]; ok {
		b.tokens = min(float64(class.Burst), b.tokens+1)
		b.seen = now
	}
}

// sweepLocked drops buckets idle past the eviction horizon (at most once a
// minute — sweep cost is amortized over traffic, not per request).
func (l *Limiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	const idle = 10 * time.Minute
	for k, b := range l.buckets {
		if now.Sub(b.seen) > idle {
			delete(l.buckets, k)
		}
	}
}

func resetSecs(tokens float64, refill time.Duration) int {
	return retrySecs((1 - tokens) * refill.Seconds())
}

type streamKey struct {
	kind string
	key  string
}

// Streams is the §7.4 concurrent-stream semaphore. Release must be called
// exactly once per successful Acquire.
type Streams struct {
	mu   sync.Mutex
	held map[streamKey]int
}

// NewStreams builds an empty stream limiter.
func NewStreams() *Streams {
	return &Streams{held: map[streamKey]int{}}
}

// Acquire takes one stream slot for key (a token id for per-token, a
// client IP for unauth per-IP); ok is false and no slot is held when the
// cap is exhausted.
func (s *Streams) Acquire(kind, key string, cap int) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := streamKey{kind, key}
	if s.held[k] >= cap {
		return nil, false
	}
	s.held[k]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.held[k] <= 1 {
			delete(s.held, k)
		} else {
			s.held[k]--
		}
	}, true
}
