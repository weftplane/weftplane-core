package store

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestUUIDv7MonotonicWithinMillisecond(t *testing.T) {
	seen := make(map[string]bool, 20000)
	prev := ""
	for i := 0; i < 20000; i++ {
		id := UUIDv7()
		if seen[id] {
			t.Fatalf("duplicate uuid %s at i=%d", id, i)
		}
		seen[id] = true
		if prev != "" && strings.Compare(id, prev) < 0 {
			t.Fatalf("uuidv7 not monotonic: %s after %s (i=%d)", id, prev, i)
		}
		prev = id
	}
}

func TestUUIDv7CounterRollKeepsOrder(t *testing.T) {
	uuid7Mu.Lock()
	uuid7Ms = time.Now().UnixMilli()
	uuid7Seq = 0x1000 // exhaust the counter: next ids roll the timestamp
	uuid7Mu.Unlock()
	first := UUIDv7()
	second := UUIDv7()
	if strings.Compare(first, second) >= 0 {
		t.Fatalf("rolled ids not monotonic: %s then %s", first, second)
	}
}

func TestUUIDv7Layout(t *testing.T) {
	raw, err := hex.DecodeString(strings.ReplaceAll(UUIDv7(), "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	if raw[6]>>4 != 0x07 {
		t.Fatalf("version nibble: %x", raw[6]>>4)
	}
	if raw[8]>>6 != 0b10 {
		t.Fatalf("variant bits: %x", raw[8]>>6)
	}
}
