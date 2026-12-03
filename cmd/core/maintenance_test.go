package main

// desiredStateKeepDays is pure env parsing — pinned because the failure
// modes are silent data loss (0 wipes acked rows; an overflowing n turns
// the GC interval negative, the same wipe).

import (
	"testing"
	"time"
)

func TestDesiredStateKeepDays(t *testing.T) {
	cases := []struct {
		env  string
		want time.Duration
	}{
		// "" matches unset: os.Getenv returns "" either way, so the
		// default branch is the same code path.
		{"", 7 * 24 * time.Hour},
		{"0", 7 * 24 * time.Hour},       // 0 = wipe-everything footgun
		{"-3", 7 * 24 * time.Hour},      // negative
		{"garbage", 7 * 24 * time.Hour}, // non-numeric
		{"999999", 7 * 24 * time.Hour},  // overflow → negative interval
		{"3651", 7 * 24 * time.Hour},    // past the cap
		{"1", 24 * time.Hour},           // lower bound accepted
		{"14", 14 * 24 * time.Hour},     // ordinary override
		{"3650", 3650 * 24 * time.Hour}, // cap accepted
	}
	for _, tc := range cases {
		t.Setenv("CORE_DESIRED_STATE_KEEP_DAYS", tc.env)
		if got := desiredStateKeepDays(); got != tc.want {
			t.Errorf("env %q = %v, want %v", tc.env, got, tc.want)
		}
	}
}
