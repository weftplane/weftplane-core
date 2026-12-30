package store

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"
)

// Same-millisecond ids are strictly ordered by a per-process rand_a counter
// (RFC 9562 §6.2 monotonic method). The audit chain is appended in lock
// order but verified in id order, so a random same-ms tail would order rows
// against insertion and break Verify. On counter exhaustion the timestamp
// rolls forward instead of wrapping (§6.2 overflow rule), so monotonicity
// holds unconditionally. Cross-process uniqueness rides rand_b.
var (
	uuid7Mu  sync.Mutex
	uuid7Ms  int64
	uuid7Seq uint16
)

// UUIDv7 returns a time-ordered UUID (RFC 9562): 48-bit unix-ms timestamp,
// 12-bit rand_a, 62-bit rand_b. App-generated per §4; PK index locality.
func UUIDv7() string {
	var b [16]byte
	uuid7Mu.Lock()
	ms := time.Now().UnixMilli()
	if ms > uuid7Ms { // new real ms restarts the counter; backward clocks clamp
		uuid7Ms, uuid7Seq = ms, 0
	}
	if uuid7Seq > 0x0FFF { // 4096 ids in one ms: roll the timestamp (§6.2)
		uuid7Ms++
		uuid7Seq = 0
	}
	seq := uuid7Seq
	uuid7Seq++
	ms = uuid7Ms // stamp the last-emitted ms, rolled or real
	uuid7Mu.Unlock()
	binary.BigEndian.PutUint64(b[0:8], uint64(ms)<<16) // #nosec G115 -- uuid7Ms starts at 0 and only advances, so ms is non-negative
	b[6] = 0x70 | byte(seq>>8)&0x0f                    // #nosec G115 -- seq is capped at 0x0FFF; version 7 + rand_a high bits
	b[7] = byte(seq)                                   // #nosec G115 -- seq is capped at 0x0FFF; rand_a same-ms counter
	if _, err := rand.Read(b[8:]); err != nil {
		panic("store: crypto/rand unavailable: " + err.Error())
	}
	b[8] = 0x80 | (b[8] & 0x3f) // RFC variant
	return formatUUID(b)
}

func formatUUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
