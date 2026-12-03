package store

// Shared §5.1 page cursor: an opaque base64url JSON {k,i,d} keyset
// token. Every list surface keys on (timestamptz desc, uuid desc) and pages
// forward, so the codec is time-typed; consumers cast the key into their
// query's ::timestamptz placeholder.

import (
	"encoding/base64"
	"encoding/json"
	"time"
)

// pageCursor is the wire form: last sort key, last id, direction.
type pageCursor struct {
	K string `json:"k"`
	I string `json:"i"`
	D string `json:"d"`
}

// encodePageCursor renders the cursor for a page whose last row has sort
// key t and id id.
func encodePageCursor(t time.Time, id string) string {
	b, _ := json.Marshal(pageCursor{K: t.UTC().Format(time.RFC3339Nano), I: id, D: "next"})
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodePageCursor parses a §5.1 cursor. The id feeds a ::uuid keyset cast
// — validating the shape here keeps a decodable-but-garbage cursor a 400,
// not a cast-error 500.
func decodePageCursor(s string) (time.Time, string, error) {
	var c pageCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &c) != nil {
		return time.Time{}, "", ErrInvalidCursor
	}
	if !uuidShape(c.I) || c.D != "next" {
		return time.Time{}, "", ErrInvalidCursor
	}
	t, err := time.Parse(time.RFC3339Nano, c.K)
	if err != nil {
		return time.Time{}, "", ErrInvalidCursor
	}
	return t, c.I, nil
}
