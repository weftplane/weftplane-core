package rbac

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeStamp struct{ v int64 }

func (f *fakeStamp) RBACVersion(context.Context) (int64, error) { return f.v, nil }

func TestSnapshotCacheReusesAndInvalidates(t *testing.T) {
	stamp := &fakeStamp{v: 1}
	c := NewSnapshotCache(stamp, time.Minute)
	ctx := context.Background()

	fills := 0
	collect := func(context.Context) ([]Binding, error) {
		fills++
		return []Binding{{Scope: "platform"}}, nil
	}

	for i := 0; i < 3; i++ {
		if _, err := c.Bindings(ctx, SubjectUser, "u1", nil, collect); err != nil {
			t.Fatal(err)
		}
	}
	if fills != 1 {
		t.Fatalf("fills = %d, want 1 (cache miss)", fills)
	}

	// Stamp bump invalidates despite the live TTL.
	stamp.v = 2
	if _, err := c.Bindings(ctx, SubjectUser, "u1", nil, collect); err != nil {
		t.Fatal(err)
	}
	if fills != 2 {
		t.Fatalf("fills = %d, want 2 (stamp bump ignored)", fills)
	}
	// Same principal+groups reuses again.
	if _, err := c.Bindings(ctx, SubjectUser, "u1", nil, collect); err != nil {
		t.Fatal(err)
	}
	if fills != 2 {
		t.Fatalf("fills = %d, want 2", fills)
	}
	// A different group set is a different snapshot key.
	if _, err := c.Bindings(ctx, SubjectUser, "u1", []string{"g1"}, collect); err != nil {
		t.Fatal(err)
	}
	if fills != 3 {
		t.Fatalf("fills = %d, want 3", fills)
	}
}

func TestSnapshotCacheTTLExpiry(t *testing.T) {
	stamp := &fakeStamp{v: 1}
	c := NewSnapshotCache(stamp, time.Nanosecond)
	fills := 0
	collect := func(context.Context) ([]Binding, error) {
		fills++
		return nil, nil
	}
	for i := 0; i < 2; i++ {
		if _, err := c.Bindings(context.Background(), SubjectUser, "u1", nil, collect); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	if fills != 2 {
		t.Fatalf("fills = %d, want 2 (TTL expiry ignored)", fills)
	}
}

func TestSnapshotCachePropagatesErrors(t *testing.T) {
	c := NewSnapshotCache(errStamp{}, time.Minute)
	_, err := c.Bindings(context.Background(), SubjectUser, "u1", nil,
		func(context.Context) ([]Binding, error) { return nil, nil })
	if err == nil {
		t.Fatal("stamp error swallowed")
	}
}

type errStamp struct{}

func (errStamp) RBACVersion(context.Context) (int64, error) {
	return 0, errors.New("stamp unavailable")
}
