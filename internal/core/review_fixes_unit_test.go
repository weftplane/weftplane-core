package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-core/internal/store"
)

func TestReviewWebhookSSRFProxyAndPinning(t *testing.T) {
	ctx := context.Background()
	for _, raw := range []string{
		"https://[64:ff9b::7f00:1]/hook",
		"https://[64:ff9b:1::7f00:1]/hook",
		"https://[2002:7f00:1::]/hook",
		"https://[2001:0::1]/hook",
		"https://[::1]/hook",
		"https://127.0.0.1/hook",
		"https://[::ffff:10.0.0.1]/hook",
	} {
		if _, err := validateWebhookEndpoint(ctx, raw, nil); err == nil {
			t.Errorf("validateWebhookEndpoint(%q) accepted disallowed address", raw)
		}
	}

	ep, err := validateWebhookEndpoint(ctx, "https://93.184.216.34/hook", nil)
	if err != nil {
		t.Fatalf("public literal rejected: %v", err)
	}
	if ep.host != "93.184.216.34" || ep.port != "443" || len(ep.ips) != 1 || ep.ips[0].String() != "93.184.216.34" {
		t.Fatalf("validated endpoint = %+v", ep)
	}

	for _, proxy := range []string{
		"ftp://127.0.0.1:3128",
		"/relative",
		"http://",
		"socks5://127.0.0.1:1080",
	} {
		if _, err := webhookHTTPClient(proxy, ep); err == nil {
			t.Errorf("webhookHTTPClient(%q) accepted invalid proxy", proxy)
		}
	}
	client, err := webhookHTTPClient("http://127.0.0.1:3128", ep)
	if err != nil {
		t.Fatalf("valid proxy rejected: %v", err)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T", client.Transport)
	}
	if tr.Proxy == nil {
		t.Error("proxy setting not installed on transport")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != ep.host ||
		tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS config = %+v", tr.TLSClientConfig)
	}
	if err := client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect err = %v, want ErrUseLastResponse", err)
	}

	req, err := webhookPinnedRequest(ctx, http.MethodPost, "https://hooks.example.com:8443/path?a=1&b=two", ep, nil)
	if err != nil {
		t.Fatalf("pinned request: %v", err)
	}
	if req.URL.Host != "93.184.216.34:443" || req.Host != "hooks.example.com:8443" {
		t.Errorf("pinned authority URL.Host=%q Host=%q", req.URL.Host, req.Host)
	}
	if req.URL.Path != "/path" || req.URL.RawQuery != "a=1&b=two" {
		t.Errorf("pinned URL path/query = %q?%q", req.URL.Path, req.URL.RawQuery)
	}

	v6ep := validatedEndpoint{host: "hooks.example.com", port: "443", ips: []net.IP{net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}}
	v6req, err := webhookPinnedRequest(ctx, http.MethodGet, "https://hooks.example.com/hook", v6ep, nil)
	if err != nil {
		t.Fatalf("IPv6 pinned request: %v", err)
	}
	if v6req.URL.Host != "[2606:2800:220:1:248:1893:25c8:1946]:443" || v6req.Host != "hooks.example.com" {
		t.Errorf("IPv6 pinned authority URL.Host=%q Host=%q", v6req.URL.Host, v6req.Host)
	}

	noIP := validatedEndpoint{host: "hooks.example.com", port: "443"}
	plainReq, err := webhookPinnedRequest(ctx, http.MethodGet, "https://hooks.example.com/hook", noIP, nil)
	if err != nil {
		t.Fatalf("unpinned request: %v", err)
	}
	if plainReq.URL.Host != "hooks.example.com" || plainReq.Host != "hooks.example.com" {
		t.Errorf("unpinned authority URL.Host=%q Host=%q", plainReq.URL.Host, plainReq.Host)
	}

	targets := make(chan string, 1)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case targets <- r.Host:
		default:
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxySrv.Close()
	proxyClient, err := webhookHTTPClient(proxySrv.URL, ep)
	if err != nil {
		t.Fatalf("proxy client: %v", err)
	}
	defer proxyClient.CloseIdleConnections()
	preq, err := webhookPinnedRequest(ctx, http.MethodPost, "https://hooks.example.com/hook", ep, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := proxyClient.Do(preq)
	if err == nil {
		resp.Body.Close()
	}
	select {
	case got := <-targets:
		if got != "93.184.216.34:443" {
			t.Errorf("proxy CONNECT target = %q, want pinned 93.184.216.34:443", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not receive CONNECT request")
	}
}

func TestReviewBoundedWebhookHandshakes(t *testing.T) {
	pending := make([]store.WebhookSubscription, 20)
	for i := range pending {
		pending[i].ID = fmt.Sprintf("sub-%02d", i)
	}
	var active, peak int32
	var mu sync.Mutex
	seen := map[string]bool{}
	started := make(chan struct{}, len(pending))
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runBoundedWebhookHandshakes(context.Background(), pending, webhookHandshakeConcurrency,
			func(_ context.Context, sub store.WebhookSubscription) {
				n := atomic.AddInt32(&active, 1)
				for {
					p := atomic.LoadInt32(&peak)
					if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
						break
					}
				}
				started <- struct{}{}
				<-release
				atomic.AddInt32(&active, -1)
				mu.Lock()
				seen[sub.ID] = true
				mu.Unlock()
			})
		close(done)
	}()
	for i := 0; i < webhookHandshakeConcurrency; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of %d workers started", i, webhookHandshakeConcurrency)
		}
	}
	select {
	case <-started:
		t.Fatalf("handshake concurrency exceeded %d", webhookHandshakeConcurrency)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("bounded handshakes did not finish")
	}
	if peak != int32(webhookHandshakeConcurrency) {
		t.Errorf("peak concurrency = %d, want %d", peak, webhookHandshakeConcurrency)
	}
	mu.Lock()
	got := len(seen)
	mu.Unlock()
	if got != len(pending) {
		t.Errorf("processed %d handshakes, want %d", got, len(pending))
	}

	var seqActive, seqPeak, seqCalls int32
	runBoundedWebhookHandshakes(context.Background(), pending[:3], 0,
		func(context.Context, store.WebhookSubscription) {
			n := atomic.AddInt32(&seqActive, 1)
			for {
				p := atomic.LoadInt32(&seqPeak)
				if n <= p || atomic.CompareAndSwapInt32(&seqPeak, p, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt32(&seqActive, -1)
			atomic.AddInt32(&seqCalls, 1)
		})
	if seqPeak != 1 || seqCalls != 3 {
		t.Errorf("concurrency<=0 peak=%d calls=%d, want peak 1 calls 3", seqPeak, seqCalls)
	}

	cctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stoppedCalls int32
	runBoundedWebhookHandshakes(cctx, pending[:10], 1, func(context.Context, store.WebhookSubscription) {
		if atomic.AddInt32(&stoppedCalls, 1) == 1 {
			cancel()
		}
	})
	if stoppedCalls != 1 {
		t.Errorf("canceled run executed %d handshakes, want 1", stoppedCalls)
	}
}

func maskedClientFrame(opcode byte, fin bool, payload []byte, mask [4]byte) []byte {
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	out := []byte{first}
	n := len(payload)
	switch {
	case n < 126:
		out = append(out, 0x80|byte(n))
	case n <= 65535:
		out = append(out, 0x80|126, byte(n>>8), byte(n))
	default:
		out = append(out, 0x80|127)
		var b [8]byte
		for i := 7; i >= 0; i-- {
			b[i] = byte(n)
			n >>= 8
		}
		out = append(out, b[:]...)
	}
	out = append(out, mask[:]...)
	for i, c := range payload {
		out = append(out, c^mask[i%4])
	}
	return out
}

func TestReviewWebSocketFrameConformance(t *testing.T) {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	valid := maskedClientFrame(0x1, true, []byte("hi"), mask)
	br := bufio.NewReader(bytes.NewReader(valid))
	fin, opcode, payload, err := readWSFrame(br)
	if err != nil || !fin || opcode != 0x1 || string(payload) != "hi" {
		t.Fatalf("valid masked client frame: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}

	serverFrame := []byte{0x81, 0x02, 'h', 'i'}
	fin, opcode, payload, err = readServerWSFrame(bufio.NewReader(bytes.NewReader(serverFrame)))
	if err != nil || !fin || opcode != 0x1 || string(payload) != "hi" {
		t.Fatalf("valid server frame: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}
	if _, _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(serverFrame))); err == nil {
		t.Error("unmasked client frame accepted")
	}
	if _, _, _, err := readServerWSFrame(bufio.NewReader(bytes.NewReader(valid))); err == nil {
		t.Error("masked server frame accepted")
	}

	emptyPing := maskedClientFrame(0x9, true, nil, mask)
	if fin, opcode, payload, err := readWSFrame(bufio.NewReader(bytes.NewReader(emptyPing))); err != nil ||
		!fin || opcode != 0x9 || len(payload) != 0 {
		t.Errorf("valid masked ping: fin=%v op=%d len=%d err=%v", fin, opcode, len(payload), err)
	}

	badFrames := map[string][]byte{
		"truncated fragment":    {0x01, 0x80, 0, 0, 0, 0},
		"reserved bit":          {0xC1, 0x80, 0, 0, 0, 0},
		"reserved rsv1":         {0x91, 0x80, 0, 0, 0, 0},
		"opcode 0x3":            {0x83, 0x80, 0, 0, 0, 0},
		"continuation":          {0x80, 0x80, 0, 0, 0, 0},
		"control len126":        {0x88, 0x80 | 126, 0x00, 0x7E},
		"nonminimal len126":     {0x81, 0x80 | 126, 0x00, 0x02, 0x12, 0x34, 0x56, 0x78, 'h' ^ 0x12, 'i' ^ 0x34},
		"nonminimal len127":     {0x81, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x12, 0x34, 0x56, 0x78, 'h' ^ 0x12, 'i' ^ 0x34},
		"64bit msb set":         {0x81, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0},
		"oversize":              {0x81, 0xFF, 0, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x01},
		"fragmented control":    maskedClientFrame(0x9, false, []byte("p"), mask),
		"continuation no start": maskedClientFrame(0x0, true, []byte("x"), mask),
	}
	for name, raw := range badFrames {
		if _, _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(raw))); err == nil {
			t.Errorf("%s: malformed client frame accepted", name)
		}
	}

	// Fragmented text reassembles across continuations.
	rawFragmented := append(
		append(maskedClientFrame(0x1, false, []byte("he"), mask),
			maskedClientFrame(0x0, false, []byte("ll"), mask)...),
		maskedClientFrame(0x0, true, []byte("o"), mask)...)
	if fin, opcode, payload, err := readWSFrame(bufio.NewReader(bytes.NewReader(rawFragmented))); err != nil ||
		!fin || opcode != 0x1 || string(payload) != "hello" {
		t.Fatalf("fragmented text reassembly: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}

	// A control frame between fragments is returned immediately, before the
	// final continuation arrives, and fragment state survives across calls.
	ping := maskedClientFrame(0x9, true, []byte("p"), mask)
	first := maskedClientFrame(0x1, false, []byte("he"), mask)
	last := maskedClientFrame(0x0, true, []byte("llo"), mask)
	interleaved := &wsClientReader{br: bufio.NewReader(bytes.NewReader(append(append([]byte{}, first...), ping...)))}
	if fin, opcode, payload, err := interleaved.readFrame(); err != nil ||
		!fin || opcode != 0x9 || string(payload) != "p" {
		t.Fatalf("interleaved ping immediate read: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}
	r := &wsClientReader{br: bufio.NewReader(bytes.NewReader(append(append(append([]byte{}, first...), ping...), last...)))}
	if fin, opcode, payload, err := r.readFrame(); err != nil ||
		!fin || opcode != 0x9 || string(payload) != "p" {
		t.Fatalf("interleaved ping: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}
	if fin, opcode, payload, err := r.readFrame(); err != nil ||
		!fin || opcode != 0x1 || string(payload) != "hello" {
		t.Fatalf("message after interleaved ping: fin=%v op=%d payload=%q err=%v", fin, opcode, payload, err)
	}

	if _, _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(append(
		maskedClientFrame(0x1, false, []byte("a"), mask),
		maskedClientFrame(0x1, true, []byte("b"), mask)...)))); err == nil {
		t.Error("new data frame during fragmentation accepted")
	}
	oversize := append(
		maskedClientFrame(0x1, false, bytes.Repeat([]byte("a"), 200000), mask),
		maskedClientFrame(0x0, true, bytes.Repeat([]byte("b"), 70000), mask)...)
	if _, _, _, err := readWSFrame(bufio.NewReader(bytes.NewReader(oversize))); err == nil ||
		!strings.Contains(err.Error(), "too large") {
		t.Errorf("oversize reassembly err = %v, want too large", err)
	}
	for _, raw := range [][]byte{
		{0x01, 0x02, 'h', 'i'},
		{0x80, 0x01, 'x'},
		{0x81, 0x7E, 0x00, 0x02, 'h', 'i'},
	} {
		if _, _, _, err := readServerWSFrame(bufio.NewReader(bytes.NewReader(raw))); err == nil {
			t.Errorf("server reader accepted non-strict frame %x", raw)
		}
	}

	unexpected := []error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, os.ErrDeadlineExceeded}
	for _, err := range unexpected {
		if !websocketReadDone(err) {
			t.Errorf("websocketReadDone(%v) = false, want true", err)
		}
	}
	for _, err := range []error{
		errors.New("websocket reserved bits set"),
		errors.New("client websocket frame must be masked"),
		errors.New("fragmented websocket frames are not supported"),
	} {
		if websocketReadDone(err) {
			t.Errorf("websocketReadDone(%v) = true for protocol error", err)
		}
	}
}

func TestReviewNormalizeDrainDelay(t *testing.T) {
	cases := []struct {
		in, want time.Duration
	}{
		{-time.Second, 5 * time.Second},
		{0, 5 * time.Second},
		{time.Millisecond, time.Second},
		{999 * time.Millisecond, time.Second},
		{time.Second, time.Second},
		{30 * time.Second, 30 * time.Second},
		{31 * time.Second, 30 * time.Second},
		{time.Hour, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := normalizeDrainDelay(tc.in); got != tc.want {
			t.Errorf("normalizeDrainDelay(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestReviewPaginationSortingCapAndFields(t *testing.T) {
	if compareSortKeys("9", "10") >= 0 || compareSortKeys("10", "9") <= 0 {
		t.Error("compareSortKeys is not numeric-aware")
	}
	if compareSortKeys("9", "9.0") != 0 {
		t.Error("compareSortKeys should treat equal numeric keys as equal")
	}
	for _, s := range []string{"", "NaN", "Inf", "+Inf", "-Inf", "Infinity", "abc"} {
		if _, ok := numericSortKey(s); ok {
			t.Errorf("numericSortKey(%q) accepted non-finite/non-numeric key", s)
		}
	}
	if f, ok := numericSortKey("1e2"); !ok || f != 100 {
		t.Errorf("numericSortKey(1e2) = %v,%v", f, ok)
	}

	all := []coreItem{
		{SortKey: "2", ID: "i2"},
		{SortKey: "10", ID: "i10"},
		{SortKey: "9", ID: "i9"},
		{SortKey: "1", ID: "i1"},
		{SortKey: "100", ID: "i100"},
	}
	var desc []string
	cursor := ""
	for {
		items := append([]coreItem(nil), all...)
		start, end, next, err := pageCoreItemsDir(items, cursor, 2, true)
		if err != nil {
			t.Fatalf("desc page: %v", err)
		}
		for _, it := range items[start:end] {
			desc = append(desc, it.ID)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if strings.Join(desc, ",") != "i100,i10,i9,i2,i1" {
		t.Errorf("numeric desc pages = %v", desc)
	}
	var asc []string
	cursor = ""
	for {
		items := append([]coreItem(nil), all...)
		start, end, next, err := pageCoreItemsDir(items, cursor, 2, false)
		if err != nil {
			t.Fatalf("asc page: %v", err)
		}
		for _, it := range items[start:end] {
			asc = append(asc, it.ID)
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if strings.Join(asc, ",") != "i1,i2,i9,i10,i100" {
		t.Errorf("numeric asc pages = %v", asc)
	}
	if _, _, _, err := pageCoreItemsDir(append([]coreItem(nil), all...), "not-a-cursor", 2, true); !errors.Is(err, store.ErrInvalidCursor) {
		t.Errorf("invalid cursor err = %v, want ErrInvalidCursor", err)
	}

	pages := 0
	got, total, err := listAllPages(context.Background(), func(_ context.Context, cursor string, limit int) ([]string, string, int, error) {
		if limit != 500 {
			t.Errorf("listAllPages limit = %d, want 500", limit)
		}
		pages++
		switch cursor {
		case "":
			return []string{"a", "b"}, "p2", 4, nil
		case "p2":
			return []string{"c", "d"}, "", 4, nil
		}
		return nil, "", 0, errors.New("unexpected cursor")
	})
	if err != nil || total != 4 || strings.Join(got, "") != "abcd" || pages != 2 {
		t.Errorf("listAllPages success: got=%v total=%d pages=%d err=%v", got, total, pages, err)
	}
	largePages := 0
	got, _, err = listAllPages(context.Background(), func(context.Context, string, int) ([]string, string, int, error) {
		largePages++
		return []string{"x"}, fmt.Sprintf("cursor-%d", largePages), 100000, nil
	})
	if !errors.Is(err, errListTooLarge) || got != nil || largePages != 100 {
		t.Errorf("listAllPages cap: got=%v pages=%d err=%v", got, largePages, err)
	}

	rr := httptest.NewRequest(http.MethodGet, "/v1/things?fields=id", nil)
	w := httptest.NewRecorder()
	writeList(w, rr, []map[string]any{}, "", 0)
	if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
		t.Errorf("empty map fields status=%d body=%s", w.Code, w.Body.String())
	}
	rr = httptest.NewRequest(http.MethodGet, "/v1/things?fields=id", nil)
	w = httptest.NewRecorder()
	writeList(w, rr, []map[string]any{}, "", 0, "id")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("empty map fields allowed status=%d body=%s", w.Code, w.Body.String())
	}

	type row struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	rr = httptest.NewRequest(http.MethodGet, "/v1/things?fields=id", nil)
	w = httptest.NewRecorder()
	writeList(w, rr, []row{{ID: "1", Name: "n"}}, "", 1)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"name"`) || !strings.Contains(w.Body.String(), `"id":"1"`) {
		t.Errorf("struct projection status=%d body=%s", w.Code, w.Body.String())
	}
	rr = httptest.NewRequest(http.MethodGet, "/v1/things?fields=bogus", nil)
	w = httptest.NewRecorder()
	writeList(w, rr, []row{{ID: "1", Name: "n"}}, "", 1)
	if w.Code != http.StatusBadRequest || !strings.HasSuffix(gapProblemType(t, w), "validation-failed") {
		t.Errorf("unknown struct field status=%d body=%s", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		err    error
		status int
		typ    string
	}{
		{store.ErrInvalidCursor, http.StatusBadRequest, "invalid-cursor"},
		{fmt.Errorf("wrapped: %w", errListTooLarge), http.StatusUnprocessableEntity, "list-too-large"},
		{errors.New("boom"), http.StatusInternalServerError, "internal"},
	} {
		w := httptest.NewRecorder()
		writeListError(w, httptest.NewRequest(http.MethodGet, "/v1/things", nil), tc.err)
		if w.Code != tc.status || !strings.HasSuffix(gapProblemType(t, w), tc.typ) {
			t.Errorf("writeListError(%v) status=%d body=%s", tc.err, w.Code, w.Body.String())
		}
	}

	rows := []row{
		{ID: "a", Name: "2"},
		{ID: "b", Name: "10"},
		{ID: "c", Name: "9"},
	}
	page, next, total, err := sortAndPageByField(rows, "", 2, true, "name")
	if err != nil || total != 3 || len(page) != 2 || page[0].Name != "10" || page[1].Name != "9" || next == "" {
		t.Errorf("sortAndPageByField: page=%+v next=%q total=%d err=%v", page, next, total, err)
	}
	page2, next2, _, err := sortAndPageByField(rows, next, 2, true, "name")
	if err != nil || len(page2) != 1 || page2[0].Name != "2" || next2 != "" {
		t.Errorf("sortAndPageByField page2: page=%+v next=%q err=%v", page2, next2, err)
	}
}

func TestReviewCanonicalQuotaAndSettings(t *testing.T) {
	for _, raw := range []string{"", "   "} {
		got, ok := canonicalQuotaJSON(json.RawMessage(raw))
		if !ok || got != nil {
			t.Errorf("canonicalQuotaJSON(%q) = %s,%v want nil,true", raw, got, ok)
		}
	}
	for _, raw := range []string{"null", " null "} {
		got, ok := canonicalQuotaJSON(json.RawMessage(raw))
		if !ok || string(got) != "{}" {
			t.Errorf("canonicalQuotaJSON(%q) = %s,%v want {},true", raw, got, ok)
		}
	}
	got, ok := canonicalQuotaJSON(json.RawMessage(`{"maxProjects":1,"maxReleases":0,"maxApiTokens":0,"maxWebhookSubscriptions":0,"maxClusters":0}`))
	if !ok {
		t.Fatal("valid quota rejected")
	}
	var decoded map[string]any
	if err := json.Unmarshal(got, &decoded); err != nil || len(decoded) != 5 {
		t.Errorf("canonical quota = %s (%v)", got, decoded)
	}
	got, ok = canonicalQuotaJSON(json.RawMessage(`{"maxClusters":3, "maxProjects":2}`))
	if !ok || string(got) != `{"maxClusters":3,"maxProjects":2}` {
		t.Errorf("canonical quota ordering = %s,%v", got, ok)
	}
	for _, raw := range []string{
		`{"maxProjects":0}`,
		`{"maxProjects":-1}`,
		`{"maxClusters":-1}`,
		`{"maxClusters":1.5}`,
		`{"maxClusters":"1"}`,
		`{"maxClusters":true}`,
		`{"maxClusters":null}`,
		`{"maxClusters":[]}`,
		`{"unknown":1}`,
		`[]`,
		`"x"`,
		`123`,
		`{"maxClusters":1} trailing`,
		`{"maxClusters":1}{"x":2}`,
	} {
		if _, ok := canonicalQuotaJSON(json.RawMessage(raw)); ok {
			t.Errorf("canonicalQuotaJSON(%q) accepted invalid quota", raw)
		}
	}

	if got, ok := canonicalObjectJSON(json.RawMessage(`{"publish.fail-closed":true}`)); !ok || string(got) != `{"publish.fail-closed":true}` {
		t.Errorf("valid settings canonical = %s,%v", got, ok)
	}
	if got, ok := canonicalObjectJSON(nil); !ok || got != nil {
		t.Errorf("nil settings = %s,%v", got, ok)
	}
	for _, raw := range []string{
		`null`,
		`[]`,
		`"x"`,
		`1`,
		`true`,
		`{"x":1} trailing`,
		`{"x":"\u0000"}`,
		`{"x":"\ud800"}`,
	} {
		if _, ok := canonicalObjectJSON(json.RawMessage(raw)); ok {
			t.Errorf("canonicalObjectJSON(%q) accepted invalid settings", raw)
		}
	}
}

func TestReviewGateDecisionFrameVerifier(t *testing.T) {
	v := NewGateDecisionFrameVerifier()
	hash := "sha256:" + strings.Repeat("a", 64)
	ctx := context.Background()
	for _, frame := range []string{
		`{"decisionId":"d1","decision":"allow"}`,
		`{"decisionId":"d2","decision":"deny","extra":{"x":1}}`,
	} {
		if err := v.VerifyAuditForward(ctx, "cluster-1", []byte(frame), hash); err != nil {
			t.Errorf("valid frame %s rejected: %v", frame, err)
		}
	}
	badInputs := []struct {
		cluster, hash, frame string
	}{
		{"", hash, `{"decisionId":"d","decision":"allow"}`},
		{"c", "", `{"decisionId":"d","decision":"allow"}`},
		{"c", "sha256:abc", `{"decisionId":"d","decision":"allow"}`},
		{"c", "sha256:" + strings.Repeat("A", 64), `{"decisionId":"d","decision":"allow"}`},
		{"c", hash, `[]`},
		{"c", hash, `null`},
		{"c", hash, `"x"`},
		{"c", hash, `{not json`},
		{"c", hash, `{"decisionId":"d","decision":"allow"} 123`},
		{"c", hash, `{"decisionId":"d","decision":"allow"}{"x":1}`},
		{"c", hash, `{"decision":"allow"}`},
		{"c", hash, `{"decisionId":" ","decision":"allow"}`},
		{"c", hash, `{"decisionId":42,"decision":"allow"}`},
		{"c", hash, `{"decisionId":"d"}`},
		{"c", hash, `{"decisionId":"d","decision":"ALLOW"}`},
		{"c", hash, `{"decisionId":"d","decision":"permit"}`},
		{"c", hash, `{"decisionId":"d","decision":true}`},
	}
	for _, tc := range badInputs {
		if err := v.VerifyAuditForward(ctx, tc.cluster, []byte(tc.frame), tc.hash); err == nil {
			t.Errorf("bad audit frame accepted: cluster=%q hash=%q frame=%q", tc.cluster, tc.hash, tc.frame)
		}
	}
}

type reviewIdem struct {
	mu            sync.Mutex
	claimCtxErr   error
	completeCtx   []error
	releaseCtx    []error
	releaseLeft   []time.Duration
	completeCalls int
	releaseCalls  int
	keys          [][]byte
	completeErr   error
	releaseErr    error
}

func (r *reviewIdem) ClaimIdempotent(ctx context.Context, key, _ []byte) (*store.Replay, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.claimCtxErr = ctx.Err()
	r.keys = append(r.keys, append([]byte(nil), key...))
	return nil, nil
}

func (r *reviewIdem) CompleteIdempotent(ctx context.Context, _ []byte, _ int, _ []byte, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.completeCalls++
	r.completeCtx = append(r.completeCtx, ctx.Err())
	return r.completeErr
}

func (r *reviewIdem) ReleaseIdempotent(ctx context.Context, _ []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releaseCalls++
	r.releaseCtx = append(r.releaseCtx, ctx.Err())
	if dl, ok := ctx.Deadline(); ok {
		r.releaseLeft = append(r.releaseLeft, time.Until(dl))
	} else {
		r.releaseLeft = append(r.releaseLeft, 0)
	}
	return r.releaseErr
}

func reviewIdemServer(r *reviewIdem) *Server {
	return &Server{idem: r}
}

func TestReviewIdempotencyReleaseScopeAndDetachedContext(t *testing.T) {
	t.Run("non-JSON response releases claim", func(t *testing.T) {
		r := &reviewIdem{}
		s := reviewIdemServer(r)
		h := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain body"))
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/things", strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", "k")
		h(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "plain body" {
			t.Errorf("response = %d %q", rec.Code, rec.Body.String())
		}
		if r.completeCalls != 0 || r.releaseCalls != 1 {
			t.Errorf("complete=%d release=%d, want 0/1", r.completeCalls, r.releaseCalls)
		}
	})

	t.Run("completion error releases claim", func(t *testing.T) {
		r := &reviewIdem{completeErr: errors.New("complete failed")}
		s := reviewIdemServer(r)
		h := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/things", strings.NewReader(`{}`))
		req.Header.Set("Idempotency-Key", "k")
		h(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
			t.Errorf("response = %d %q", rec.Code, rec.Body.String())
		}
		if r.completeCalls != 1 || r.releaseCalls != 1 {
			t.Errorf("complete=%d release=%d, want 1/1", r.completeCalls, r.releaseCalls)
		}
	})

	t.Run("handler panic releases claim with detached context and propagates", func(t *testing.T) {
		r := &reviewIdem{}
		s := reviewIdemServer(r)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		h := s.idempotent(func(http.ResponseWriter, *http.Request) {
			cancel()
			panic("handler boom")
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/things", strings.NewReader(`{}`)).WithContext(ctx)
		req.Header.Set("Idempotency-Key", "k")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			h(rec, req)
		}()
		if recovered != "handler boom" {
			t.Errorf("panic propagated as %v, want handler boom", recovered)
		}
		if r.completeCalls != 0 || r.releaseCalls != 1 {
			t.Errorf("complete=%d release=%d, want 0/1", r.completeCalls, r.releaseCalls)
		}
		if len(r.releaseCtx) != 1 || r.releaseCtx[0] != nil {
			t.Errorf("release ctx errors = %v, want [nil]", r.releaseCtx)
		}
		if len(r.releaseLeft) != 1 || r.releaseLeft[0] <= 0 || r.releaseLeft[0] > 5*time.Second {
			t.Errorf("panic release deadline = %v, want (0, 5s]", r.releaseLeft)
		}
		if len(r.keys) != 1 {
			t.Errorf("claim keys = %d, want 1", len(r.keys))
		}
	})

	t.Run("completion context detached from canceled request", func(t *testing.T) {
		r := &reviewIdem{}
		s := reviewIdemServer(r)
		ctx, cancel := context.WithCancel(context.Background())
		h := s.idempotent(func(w http.ResponseWriter, req *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true}`))
			cancel()
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/things", strings.NewReader(`{}`)).WithContext(ctx)
		req.Header.Set("Idempotency-Key", "k")
		h(rec, req)
		if len(r.completeCtx) != 1 || r.completeCtx[0] != nil {
			t.Errorf("completion ctx errors = %v, want [nil]", r.completeCtx)
		}
	})

	t.Run("query is part of the idempotency scope", func(t *testing.T) {
		base := idempotencyScope("k", "u", http.MethodPost, "/v1/workspaces?x=1")
		same := idempotencyScope("k", "u", http.MethodPost, "/v1/workspaces?x=1")
		diffQuery := idempotencyScope("k", "u", http.MethodPost, "/v1/workspaces?x=2")
		noQuery := idempotencyScope("k", "u", http.MethodPost, "/v1/workspaces")
		if base != same {
			t.Error("same key/principal/method/URI produced different scope")
		}
		if base == diffQuery || base == noQuery {
			t.Error("query string is not included in idempotency scope")
		}
	})

	t.Run("query changes claim key and executes independently", func(t *testing.T) {
		r := &reviewIdem{}
		s := reviewIdemServer(r)
		var calls int
		h := s.idempotent(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			_, _ = w.Write([]byte(fmt.Sprintf(`{"call":%d}`, calls)))
		})
		for _, uri := range []string{"/v1/things?a=1", "/v1/things?a=2", "/v1/things?a=1"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, uri, strings.NewReader(`{}`))
			req.Header.Set("Idempotency-Key", "k")
			h(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("uri %s status %d: %s", uri, rec.Code, rec.Body.String())
			}
		}
		if calls != 3 {
			t.Errorf("handler calls = %d, want 3 (fake claims never replay)", calls)
		}
		if len(r.keys) != 3 || bytes.Equal(r.keys[0], r.keys[1]) || !bytes.Equal(r.keys[0], r.keys[2]) {
			t.Errorf("claim keys = %x, want first==third and distinct second", r.keys)
		}
	})
}

func TestReviewLogHubSlowSubscriberAndMapCleanup(t *testing.T) {
	key := "ns/rel/" + store.UUIDv7()
	src := newFakeLogSource()
	h := newLogHub()
	fast, _, resync, unsubFast := h.subscribe(key, LogStreamRequest{Namespace: "ns", ReleaseName: "rel"}, src, 0)
	defer unsubFast()
	if resync {
		t.Fatal("fresh subscribe unexpectedly resync")
	}
	slow, _, _, unsubSlow := h.subscribe(key, LogStreamRequest{Namespace: "ns", ReleaseName: "rel"}, src, 0)
	defer unsubSlow()

	var fastLogs int32
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		for ev := range fast {
			if ev.Kind == "log" {
				atomic.AddInt32(&fastLogs, 1)
			}
		}
	}()

	const total = logSubChanCap + 50
	for i := 0; i < total; i++ {
		src.emit(LogChunk{Time: time.Unix(int64(1700000000+i), 0).UTC(), Line: fmt.Sprintf("line-%d\n", i)})
	}
	src.close()

	select {
	case <-fastDone:
	case <-time.After(5 * time.Second):
		t.Fatal("fast subscriber did not finish")
	}
	if got := atomic.LoadInt32(&fastLogs); got != total {
		t.Errorf("fast subscriber logs = %d, want %d", got, total)
	}

	var slowEvents []logStreamEvent
	for ev := range slow {
		slowEvents = append(slowEvents, ev)
	}
	if len(slowEvents) != 1 || slowEvents[0].Kind != "status" {
		t.Fatalf("slow subscriber events = %+v, want single resync status", slowEvents)
	}
	if state, _ := slowEvents[0].Status["state"]; state != "resync" {
		t.Errorf("slow subscriber status = %v", slowEvents[0].Status)
	}
	unsubSlow()

	h.mu.Lock()
	streamCount := len(h.streams)
	h.mu.Unlock()
	if streamCount != 0 {
		t.Errorf("stream map entries after finish = %d, want 0", streamCount)
	}

	// Reference-counted cleanup: unsubscribing one of two consumers keeps
	// the stream; unsubscribing the last removes it immediately.
	h2 := newLogHub()
	src2 := newFakeLogSource()
	defer src2.close()
	_, _, _, u1 := h2.subscribe("k2", LogStreamRequest{}, src2, 0)
	_, _, _, u2 := h2.subscribe("k2", LogStreamRequest{}, src2, 0)
	u1()
	h2.mu.Lock()
	n := len(h2.streams)
	h2.mu.Unlock()
	if n != 1 {
		t.Errorf("stream removed while one subscriber remained: %d", n)
	}
	u2()
	u2()
	h2.mu.Lock()
	n = len(h2.streams)
	h2.mu.Unlock()
	if n != 0 {
		t.Errorf("stream map entries after last unsubscribe = %d, want 0", n)
	}
}
