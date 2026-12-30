package rbac

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// VersionSource is the §6.2 invalidation stamp: bumped on every
// binding/role write; each request reads it (one cheap indexed read, O(1))
// and the cache drops entries whose stamp moved — binding writes take
// effect within one request instead of one TTL window.
type VersionSource interface {
	RBACVersion(ctx context.Context) (int64, error)
}

type snapshot struct {
	version  int64
	bindings []Binding
	expires  time.Time
}

// SnapshotCache caches a principal's collected bindings for the §6.2 TTL
// (20 s per replica), additionally invalidated by the version stamp.
type SnapshotCache struct {
	TTL time.Duration
	src VersionSource

	mu      sync.Mutex
	entries map[string]snapshot

	hits   atomic.Uint64
	misses atomic.Uint64
}

func NewSnapshotCache(src VersionSource, ttl time.Duration) *SnapshotCache {
	return &SnapshotCache{TTL: ttl, src: src, entries: map[string]snapshot{}}
}

// Bindings returns the principal's cached bindings or fills the cache via
// collect. Groups are part of the key: they are fixed at session creation
// (§6.1), and a session presenting a different set is a different snapshot.
func (c *SnapshotCache) Bindings(ctx context.Context, subjectType, subjectID string, groups []string, collect func(context.Context) ([]Binding, error)) ([]Binding, error) {
	key := subjectType + "/" + subjectID
	if len(groups) > 0 {
		key += "/" + strings.Join(groups, ",")
	}
	version, err := c.src.RBACVersion(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	ent, ok := c.entries[key]
	c.mu.Unlock()
	if ok && ent.version == version && time.Now().Before(ent.expires) {
		c.hits.Add(1)
		return ent.bindings, nil
	}
	b, err := collect(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.entries[key] = snapshot{version: version, bindings: b, expires: time.Now().Add(c.TTL)}
	c.mu.Unlock()
	c.misses.Add(1)
	return b, nil
}

// HitRatio reports the cumulative snapshot cache hit ratio (0..1), 0 before
// the first decision.
func (c *SnapshotCache) HitRatio() float64 {
	h := c.hits.Load()
	m := c.misses.Load()
	if h+m == 0 {
		return 0
	}
	return float64(h) / float64(h+m)
}
