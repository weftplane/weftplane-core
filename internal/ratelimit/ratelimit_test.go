package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func TestAllowBurstThenDeny(t *testing.T) {
	l := New()
	for i := 0; i < Auth.Burst; i++ {
		ok, _, _ := l.Allow(Auth, "k1")
		if !ok {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	ok, h, retry := l.Allow(Auth, "k1")
	if ok || h.Limit != Auth.PerMinute || h.Remaining != 0 || retry < 1 {
		t.Fatalf("burst-exceeded request allowed or headers wrong: ok=%v %+v retry=%d", ok, h, retry)
	}
	// Distinct keys are independent buckets.
	if ok, _, _ = l.Allow(Auth, "k2"); !ok {
		t.Fatal("fresh key denied")
	}
}

func TestRefundRestoresToken(t *testing.T) {
	l := New()
	for i := 0; i < Auth.Burst; i++ {
		l.Allow(Auth, "k")
	}
	if ok, _, _ := l.Allow(Auth, "k"); ok {
		t.Fatal("bucket should be empty")
	}
	l.Refund(Auth, "k")
	if ok, _, _ := l.Allow(Auth, "k"); !ok {
		t.Fatal("refunded token not spendable")
	}
}

func TestEvictionBoundsMap(t *testing.T) {
	l := New()
	for i := 0; i < 500; i++ {
		l.Allow(Default, keyFor(i))
	}
	if len(l.buckets) != 500 {
		t.Fatalf("bucket count = %d, want 500", len(l.buckets))
	}
	for _, b := range l.buckets {
		b.seen = b.seen.Add(-11 * time.Minute)
	}
	l.lastSweep = time.Now().Add(-2 * time.Minute) // due for a sweep
	l.Allow(Default, "fresh")
	if len(l.buckets) > 1 {
		t.Fatalf("idle buckets not evicted: %d left", len(l.buckets))
	}
}

func keyFor(i int) string { return fmt.Sprintf("key-%d", i) }

func TestStreamsCapAndRelease(t *testing.T) {
	s := NewStreams()
	var releases []func()
	for i := 0; i < StreamsPerToken; i++ {
		rel, ok := s.Acquire("token", "t1", StreamsPerToken)
		if !ok {
			t.Fatalf("slot %d denied", i)
		}
		releases = append(releases, rel)
	}
	if _, ok := s.Acquire("token", "t1", StreamsPerToken); ok {
		t.Fatal("cap exceeded without denial")
	}
	if _, ok := s.Acquire("ip", "1.2.3.4", StreamsPerIPUnauth); !ok {
		t.Fatal("independent key denied")
	}
	releases[0]()
	if _, ok := s.Acquire("token", "t1", StreamsPerToken); !ok {
		t.Fatal("released slot not reacquirable")
	}
}
