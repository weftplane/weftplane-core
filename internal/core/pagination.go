package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/weftplane/weftplane-core/internal/httpx"
	"github.com/weftplane/weftplane-core/internal/store"
)

// parseFields parses §5.1 ?fields=a,b,c. Empty means no projection.
func parseFields(r *http.Request) []string {
	raw := strings.TrimSpace(r.URL.Query().Get("fields"))
	if raw == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// sortSpec parses ?sort=-createdAt over a documented field allowlist. The
// empty value means the handler's default order.
func sortSpec(r *http.Request, allowed ...string) (field string, desc bool, err error) {
	raw := strings.TrimSpace(r.URL.Query().Get("sort"))
	if raw == "" {
		return "", false, nil
	}
	desc = strings.HasPrefix(raw, "-")
	name := strings.TrimPrefix(raw, "-")
	for _, a := range allowed {
		if name == a {
			return name, desc, nil
		}
	}
	return "", false, errors.New("unsupported sort field")
}

func invalidSortProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "validation-failed", Title: "Invalid sort", Status: http.StatusBadRequest,
		Detail: "sort must name a documented field, optionally prefixed with '-'",
	})
}

func invalidCursorProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "invalid-cursor", Title: "Invalid page cursor", Status: http.StatusBadRequest,
	})
}

func invalidFieldsProblem(w http.ResponseWriter, r *http.Request) {
	httpx.WriteProblem(w, r, httpx.Problem{
		Type: "validation-failed", Title: "Invalid fields projection", Status: http.StatusBadRequest,
		Detail: "fields must name documented item properties",
	})
}

// projectionKeys reports the JSON field names accepted by ?fields for T.
// Struct tags are authoritative even when the current page is empty; map
// rows fall back to the keys present on the page.
var errListTooLarge = errors.New("core: collection too large to sort in memory; narrow the query or omit sort")

func projectionKeys[T any](rows []map[string]any) (map[string]bool, bool) {
	t := reflect.TypeOf((*T)(nil)).Elem()
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		keys := map[string]bool{}
		collectJSONFields(t, keys)
		return keys, true
	}
	keys := map[string]bool{}
	for _, row := range rows {
		for k := range row {
			keys[k] = true
		}
	}
	return keys, len(rows) > 0
}

func collectJSONFields(t reflect.Type, keys map[string]bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			collectJSONFields(f.Type, keys)
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		keys[name] = true
	}
}

// writeList renders the §5.1 list envelope {items, nextCursor, totalEstimate},
// applying ?fields projection when present.
func writeList[T any](w http.ResponseWriter, r *http.Request, items []T, next string, total int, allowedFields ...string) {
	var nextPtr *string
	if next != "" {
		n := next
		nextPtr = &n
	}
	if f := parseFields(r); len(f) > 0 {
		raw, err := json.Marshal(items)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"type": "internal"})
			return
		}
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); err != nil {
			rows = nil
		}
		allowed, known := projectionKeys[T](rows)
		if len(allowedFields) > 0 {
			allowed = map[string]bool{}
			for _, k := range allowedFields {
				allowed[k] = true
			}
			known = true
		}
		if known {
			for _, k := range f {
				if !allowed[k] {
					invalidFieldsProblem(w, r)
					return
				}
			}
		} else if len(items) == 0 {
			// An empty map-typed list has no row keys to infer; reject
			// unverifiable projections rather than silently bypassing the
			// field allowlist.
			invalidFieldsProblem(w, r)
			return
		}
		filtered := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out := make(map[string]any, len(f))
			for _, k := range f {
				if v, ok := row[k]; ok {
					out[k] = v
				}
			}
			filtered = append(filtered, out)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items": filtered, "nextCursor": nextPtr, "totalEstimate": total,
		})
		return
	}
	if items == nil {
		items = []T{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "nextCursor": nextPtr, "totalEstimate": total,
	})
}

// coreCursor is the non-UUID flavor of the §5.1 opaque cursor used by
// collections (releases, definitions) whose sort key is (createdAt, name).
type coreCursor struct {
	K string `json:"k"`
	I string `json:"i"`
	D string `json:"d"`
}

func encodeCoreCursor(k, id string) string {
	b, _ := json.Marshal(coreCursor{K: k, I: id, D: "next"})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCoreCursor(s string) (string, string, error) {
	var c coreCursor
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &c) != nil || c.D != "next" || c.I == "" {
		return "", "", store.ErrInvalidCursor
	}
	return c.K, c.I, nil
}

type coreItem struct {
	SortKey string
	ID      string
}

// pageCoreItems applies keyset paging over an already newest-first ID list
// keyed by (k desc, i desc). Cursor k is the opaque sort key.
func pageCoreItems(all []coreItem, cursor string, limit int) (start, end int, next string, err error) {
	return pageCoreItemsDir(all, cursor, limit, true)
}

func numericSortKey(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func compareSortKeys(a, b string) int {
	fa, oka := numericSortKey(a)
	fb, okb := numericSortKey(b)
	if oka && okb {
		if fa < fb {
			return -1
		}
		if fa > fb {
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}

func pageCoreItemsDir(all []coreItem, cursor string, limit int, desc bool) (start, end int, next string, err error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	sort.SliceStable(all, func(i, j int) bool {
		if c := compareSortKeys(all[i].SortKey, all[j].SortKey); c != 0 {
			if desc {
				return c > 0
			}
			return c < 0
		}
		if desc {
			return all[i].ID > all[j].ID
		}
		return all[i].ID < all[j].ID
	})
	if cursor != "" {
		k, id, derr := decodeCoreCursor(cursor)
		if derr != nil {
			return 0, 0, "", derr
		}
		start = len(all)
		for i := range all {
			c := compareSortKeys(all[i].SortKey, k)
			after := c < 0 || (c == 0 && all[i].ID < id)
			if !desc {
				after = c > 0 || (c == 0 && all[i].ID > id)
			}
			if after {
				start = i
				break
			}
		}
	}
	end = start + limit
	if end > len(all) {
		end = len(all)
	}
	if end < len(all) && end > start {
		next = encodeCoreCursor(all[end-1].SortKey, all[end-1].ID)
	}
	return start, end, next, nil
}

// listAllPages drains a store paged reader into one slice so in-memory
// ?sort can order the whole collection before keyset paging.
func listAllPages[T any](ctx context.Context, fetch func(context.Context, string, int) ([]T, string, int, error)) ([]T, int, error) {
	var all []T
	cursor := ""
	total := 0
	for i := 0; i < 100; i++ {
		items, next, tot, err := fetch(ctx, cursor, 500)
		if err != nil {
			return nil, 0, err
		}
		all = append(all, items...)
		total = tot
		if next == "" {
			return all, total, nil
		}
		cursor = next
	}
	return nil, total, errListTooLarge
}

// sortAndPageByField orders a full collection by the JSON field named by
// ?sort (string form; timestamps sort lexicographically in RFC3339) and
// applies keyset paging over the resulting order.
func sortAndPageByField[T any](all []T, cursor string, limit int, desc bool, field string) ([]T, string, int, error) {
	items := make([]coreItem, 0, len(all))
	lookup := make(map[string]T, len(all))
	for i := range all {
		raw, _ := json.Marshal(all[i])
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		id, _ := m["id"].(string)
		if id == "" {
			id = fmt.Sprintf("%06d", i)
		}
		sortKey := ""
		if v, ok := m[field]; ok && v != nil {
			sortKey = fmt.Sprint(v)
		}
		items = append(items, coreItem{SortKey: sortKey, ID: id})
		lookup[id] = all[i]
	}
	start, end, next, err := pageCoreItemsDir(items, cursor, limit, desc)
	if err != nil {
		return nil, "", 0, err
	}
	out := make([]T, 0, end-start)
	for _, it := range items[start:end] {
		out = append(out, lookup[it.ID])
	}
	return out, next, len(all), nil
}

// parseListSort parses ?sort against the handler's JSON field allowlist and
// writes the 400 problem on an unsupported field.
func parseListSort(w http.ResponseWriter, r *http.Request, allowed ...string) (string, bool, bool) {
	field, desc, err := sortSpec(r, allowed...)
	if err != nil {
		invalidSortProblem(w, r)
		return "", false, false
	}
	return field, desc, true
}

func listPageParams(r *http.Request) (cursor string, limit int) {
	return r.URL.Query().Get("cursor"), queryInt(r, "limit")
}

// listWithSort runs the store's default cursor page, or drains all pages
// and applies an explicit ?sort order over the JSON-rendered items.
func listWithSort[T any, J any](r *http.Request, cursor string, limit int, sortField string, desc bool,
	fetch func(context.Context, string, int) ([]T, string, int, error), render func(T) J) ([]J, string, int, error) {
	if sortField != "" {
		all, _, err := listAllPages(r.Context(), fetch)
		if err != nil {
			return nil, "", 0, err
		}
		out := make([]J, 0, len(all))
		for _, it := range all {
			out = append(out, render(it))
		}
		return sortAndPageByField(out, cursor, limit, desc, sortField)
	}
	items, next, total, err := fetch(r.Context(), cursor, limit)
	if err != nil {
		return nil, "", 0, err
	}
	out := make([]J, 0, len(items))
	for _, it := range items {
		out = append(out, render(it))
	}
	return out, next, total, nil
}

func writeListError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrInvalidCursor) {
		invalidCursorProblem(w, r)
		return
	}
	if errors.Is(err, errListTooLarge) {
		httpx.WriteProblem(w, r, httpx.Problem{
			Type: "list-too-large", Title: "Collection too large to sort",
			Detail: "Narrow the query or omit ?sort; at most 50,000 items can be sorted in memory.",
			Status: http.StatusUnprocessableEntity,
		})
		return
	}
	internal(w, r)
}
