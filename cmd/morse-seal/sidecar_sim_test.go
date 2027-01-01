// test-kind: Scenario in the simulated world

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trymorse/morse-seal/verify"
	"github.com/trymorse/morse-seal/seal"
)

type simRelay struct {
	t            *testing.T
	mu           sync.Mutex
	identity     *seal.Identity
	environment  string
	attestations atomic.Int32
	plainContent atomic.Int32
	opened       []seal.Request
	refuseClear  int
	behind       time.Duration
	cut          bool
	veiled       string
}

func newSimRelay(t *testing.T) (*simRelay, *httptest.Server) {
	t.Helper()
	identity, err := seal.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r := &simRelay{t: t, identity: identity, environment: "dev"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/attestation", r.attestation)
	mux.HandleFunc("POST /v1/sealed", r.sealed)
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer sk_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"stub"}]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		r.plainContent.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return r, server
}

func (r *simRelay) rotate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.identity, _ = seal.NewIdentity()
}

func (r *simRelay) attestation(w http.ResponseWriter, _ *http.Request) {
	r.attestations.Add(1)
	r.mu.Lock()
	now := time.Now().Add(-r.behind)
	doc := verify.StandIn{Environment: r.environment, PublicKey: r.identity.PublicKey(), IssuedAt: now}.Document()
	r.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object":      "proxy_attestation",
		"environment": r.environment,
		"instances":   []string{base64.StdEncoding.EncodeToString(doc)},
		"proxy_time":  now.Unix(),
	})
}

func (r *simRelay) sealed(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Authorization") != "Bearer sk_test" || req.Header.Get("Content-Type") != seal.ContentType {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":"invalid_api_key"}}`)
		return
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	opened, err := r.identity.Open(body)
	if err == nil {
		r.opened = append(r.opened, opened)
	}
	refuseClear, cut, veiled := r.refuseClear, r.cut, r.veiled
	r.mu.Unlock()
	if errors.Is(err, seal.ErrKeyUnknown) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMisdirectedRequest)
		_, _ = io.WriteString(w, `{"error":{"code":"sealed_key_unknown"},"instances":[]}`)
		return
	}
	if err != nil {
		r.t.Errorf("open: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if refuseClear != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Ratelimit-Limit-Requests", "600")
		w.Header().Set("X-Ratelimit-Remaining-Requests", "0")
		w.Header().Set("X-Ratelimit-Reset-Requests", "3s")
		w.Header().Set("X-Ratelimit-Limit-Concurrency", "10")
		w.Header().Set("X-Ratelimit-Remaining-Concurrency", "0")
		w.WriteHeader(refuseClear)
		_, _ = io.WriteString(w, `{"error":{"code":"rate_limit_exceeded"}}`)
		return
	}
	r.writeSealedStream(w, opened.CEK, cut, veiled)
}

func (r *simRelay) writeSealedStream(w http.ResponseWriter, cek [32]byte, cut bool, veiled string) {
	w.Header().Set("Content-Type", seal.ContentType)
	w.Header().Set("X-Request-Id", "req_123")
	w.Header().Set("X-Ratelimit-Limit-Concurrency", "10")
	w.Header().Set("X-Ratelimit-Remaining-Concurrency", "9")
	w.Header().Set("Anthropic-Ratelimit-Requests-Limit", "600")
	w.Header().Set("Anthropic-Ratelimit-Requests-Remaining", "59")
	w.Header().Set("Anthropic-Ratelimit-Requests-Reset", "2026-12-09T07:15:03Z")
	w.WriteHeader(http.StatusOK)
	g := &simGate{w: w}
	flushed := make(chan struct{}, 8)
	stream, err := seal.NewStream(g, func() {
		g.flush()
		flushed <- struct{}{}
	}, cek)
	if err != nil {
		r.t.Fatal(err)
	}
	head := seal.ReplyHead{Status: 200, Headers: http.Header{"Content-Type": {"text/event-stream"}}}
	if veiled != "" {
		head.Headers.Set(headerPrivacyVeil, veiled)
	}
	stream.Begin(head)
	for _, line := range []string{`data: {"choices":[{"delta":{"content":"hel"}}]}`, `data: {"choices":[{"delta":{"content":"lo"}}]}`, "data: [DONE]"} {
		_, _ = io.WriteString(stream, line+"\n\n")
		if cut {
			<-flushed
			<-flushed
			g.shut()
			return
		}
	}
	stream.Close()
}

type simGate struct {
	mu     sync.Mutex
	w      http.ResponseWriter
	closed bool
}

func (g *simGate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return len(p), nil
	}
	return g.w.Write(p)
}

func (g *simGate) flush() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		_ = http.NewResponseController(g.w).Flush()
	}
}

func (g *simGate) shut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}

func simWritePins(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(path, []byte(`[{"commit":"c0ffee","version":"v1","environment":"dev","pcr0":"`+strings.Repeat("a0", 48)+`","pcr1":"`+strings.Repeat("a1", 48)+`","pcr2":"`+strings.Repeat("a2", 48)+`","built_at":"2026-10-01T00:00:00Z","revoked":false}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func post(t *testing.T, base, path, body string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Post(base+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, string(out)
}

const chat = `{"model":"stub","stream":true,"messages":[{"role":"user","content":"hi"}]}`

func checkSidecarRouteClassification(t *testing.T) {
	t.Helper()
	for _, c := range []struct {
		method, path string
		sealed       bool
	}{
		{"GET", "/v1/models", false},
		{"GET", "/v1/attestation", false},
		{"GET", "/v1/receipts/rcpt_1", false},
		{"GET", "/v1/videos/video_1", false},
		{"GET", "/v1/videos/video_1/content", true},
		{"POST", "/v1/chat/completions", true},
		{"POST", "/v1/images/generations", true},
		{"POST", "/v1/videos", true},
		{"POST", "/v1/search", true},
		{"POST", "/v1/models", true},
	} {
		r, relaySrv := newSimRelay(t)
		s, err := configure(options{upstream: relaySrv.URL, key: "sk_test", pins: simWritePins(t), env: "dev", dev: true})
		if err != nil {
			t.Fatal(err)
		}
		sc := httptest.NewServer(s)
		req, _ := http.NewRequest(c.method, sc.URL+c.path, strings.NewReader(`{"model":"stub"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		sc.Close()
		if (len(r.opened) == 1) != c.sealed {
			t.Errorf("%s %s: sealed=%v want %v", c.method, c.path, len(r.opened) == 1, c.sealed)
		}
	}
}

// why: the door takes a GET outside a seal only with a declared length of 0. The relay here speaks HTTP/2, as the door
// does: over HTTP/1.1 net/http finds an empty body by reading it first, so an unknown length never shows.
func checkSidecarPlainRoutesArriveWithoutABody(t *testing.T) {
	t.Helper()
	type arrival struct {
		path   string
		proto  int
		length int64
	}
	arrivals := make(chan arrival, 1)
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		arrivals <- arrival{r.URL.Path, r.ProtoMajor, r.ContentLength}
	}))
	relay.EnableHTTP2 = true
	relay.StartTLS()
	defer relay.Close()
	s, err := configure(options{upstream: relay.URL, key: "sk_test", pins: simWritePins(t), env: "dev", dev: true})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(relay.Certificate())
	transport, ok := s.relay.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the sidecar's relay client uses a %T, want an *http.Transport", s.relay.Transport)
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	sc := httptest.NewServer(s)
	defer sc.Close()

	ids := strings.NewReplacer("{id...}", "z-ai/glm-5.3", "{id}", "rcpt_1")
	for _, rt := range seal.Routes {
		if rt.Sealed {
			continue
		}
		_, pattern, _ := strings.Cut(rt.Pattern, " ")
		path := ids.Replace(pattern)
		resp, err := http.Get(sc.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d, want the relay's 200", path, resp.StatusCode)
			continue
		}
		if got, want := <-arrivals, (arrival{path, 2, 0}); got != want {
			t.Errorf("GET %s reached the relay as %+v, want %+v", path, got, want)
		}
	}
}

func checkSidecarSealingAndRefusals(t *testing.T) {
	t.Helper()
	r, relaySrv := newSimRelay(t)
	s, err := configure(options{upstream: relaySrv.URL, key: "sk_test", pins: simWritePins(t), env: "dev", floor: "tee", dev: true})
	if err != nil {
		t.Fatal(err)
	}
	sc := httptest.NewServer(s)
	defer sc.Close()

	resp, body := post(t, sc.URL, "/v1/chat/completions?x=1", chat)
	if resp.StatusCode != 200 || resp.Header.Get("X-Request-Id") != "req_123" || !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("sealed chat: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	if resp, _ := post(t, sc.URL, "/v1/chat/completions", chat); resp.StatusCode != 200 || r.attestations.Load() != 1 {
		t.Fatalf("expected cached attestation, got %d fetches", r.attestations.Load())
	}
	r.rotate()
	if resp, body := post(t, sc.URL, "/v1/chat/completions", chat); resp.StatusCode != 200 || !strings.Contains(body, "[DONE]") || r.attestations.Load() != 2 {
		t.Fatalf("after rotate: %d %q fetches=%d", resp.StatusCode, body, r.attestations.Load())
	}
	for _, path := range []string{"/v1/images/generations", "/v1/search", "/v1/videos"} {
		if resp, out := post(t, sc.URL, path, `{"model":"stub"}`); resp.StatusCode != 400 || !strings.Contains(out, "floor_unsupported_route") {
			t.Errorf("floor %s: %d %s", path, resp.StatusCode, out)
		}
	}
	checkSidecarClearAndCutRefusals(t, r, sc.URL)
}

func checkSidecarClearAndCutRefusals(t *testing.T, r *simRelay, url string) {
	t.Helper()
	r.mu.Lock()
	r.refuseClear = http.StatusTooManyRequests
	r.mu.Unlock()
	resp, out := post(t, url, "/v1/messages", chat)
	if resp.StatusCode != 429 || !strings.Contains(out, "rate_limit_exceeded") || resp.Header.Get("Anthropic-Ratelimit-Requests-Limit") != "600" {
		t.Fatalf("clear 429: %d %v %s", resp.StatusCode, resp.Header, out)
	}
	r.mu.Lock()
	r.refuseClear = http.StatusOK
	r.mu.Unlock()
	if resp, out := post(t, url, "/v1/chat/completions", chat); resp.StatusCode != 502 || !strings.Contains(out, "sealed_reply_missing") {
		t.Fatalf("unsealed 200: %d %s", resp.StatusCode, out)
	}
	r.mu.Lock()
	r.refuseClear = 0
	r.cut = true
	r.mu.Unlock()
	cutResp, err := http.Post(url+"/v1/chat/completions", "application/json", strings.NewReader(chat))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(cutResp.Body); err == nil {
		t.Fatal("truncated stream ended cleanly")
	}
	cutResp.Body.Close()
}

func checkSidecarAttestationAndGuards(t *testing.T) {
	t.Helper()
	for _, c := range []struct {
		env  string
		dev  bool
		want string
	}{
		{"dev", false, "only with --dev"},
		{"prod", true, "the proxy is dev, not prod"},
	} {
		_, relaySrv := newSimRelay(t)
		s, err := configure(options{upstream: relaySrv.URL, key: "sk_test", pins: simWritePins(t), env: c.env, dev: c.dev})
		if err != nil {
			t.Fatal(err)
		}
		sc := httptest.NewServer(s)
		resp, out := post(t, sc.URL, "/v1/chat/completions", chat)
		sc.Close()
		if resp.StatusCode != 502 || !strings.Contains(out, c.want) {
			t.Errorf("%+v: %d %s", c, resp.StatusCode, out)
		}
	}
	r, relaySrv := newSimRelay(t)
	r.behind = 6 * time.Hour
	s, _ := configure(options{upstream: relaySrv.URL, key: "sk_test", pins: simWritePins(t), env: "dev", dev: true})
	sc := httptest.NewServer(s)
	if resp, out := post(t, sc.URL, "/v1/chat/completions", chat); resp.StatusCode != 502 || !strings.Contains(out, "minutes old") {
		t.Fatalf("stale doc: %d %s", resp.StatusCode, out)
	}
	sc.Close()
	checkSidecarTraversalAndHostOrigin(t)
}

func checkSidecarTraversalAndHostOrigin(t *testing.T) {
	t.Helper()
	r2, relaySrv2 := newSimRelay(t)
	s2, _ := configure(options{upstream: relaySrv2.URL, key: "sk_test", pins: simWritePins(t), env: "dev", dev: true, listen: "box.lan:4141"})
	if _, err := s2.keys(context.Background()); err != nil {
		t.Fatal(err)
	}
	sc2 := httptest.NewServer(s2)
	defer sc2.Close()
	if resp, body := post(t, sc2.URL, "/v1/chat/completions", chat); resp.StatusCode != 200 || !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("streamed reply: %d %q", resp.StatusCode, body)
	}
	checkSidecarTraversalPaths(t, sc2.URL)
	for _, c := range []struct{ host, origin, want string }{
		{"", "http://attacker.example", "origin_refused"},
		{"evil.example", "", "host_refused"},
		{"box.lan:80", "", "host_refused"},
	} {
		req, _ := http.NewRequest(http.MethodPost, sc2.URL+"/v1/chat/completions", strings.NewReader(chat))
		req.Host = c.host
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		resp, _ := http.DefaultClient.Do(req)
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 || !strings.Contains(string(out), c.want) {
			t.Errorf("host/origin %+v: %d %s", c, resp.StatusCode, out)
		}
	}
	okHostReq, _ := http.NewRequest(http.MethodPost, sc2.URL+"/v1/chat/completions", strings.NewReader(chat))
	okHostReq.Host = "box.lan:4141"
	resp, err := http.DefaultClient.Do(okHostReq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("listen host rejected: %v", err)
	}
	resp.Body.Close()
	if r2.plainContent.Load() != 0 {
		t.Fatalf("refused traversal reached relay")
	}
}

func checkSidecarTraversalPaths(t *testing.T, base string) {
	t.Helper()
	for _, id := range []string{"..%2F..%2Fv1%2Flookup%2Fsvc%2Fpath", "%2E%2E", "a%2Fb", "..%5C..%5Cv1%5Csearch"} {
		resp, _ := http.Get(base + "/v1/receipts/" + id)
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 400 || !strings.Contains(string(out), "invalid_path") {
			t.Errorf("traversal %s: %d %s", id, resp.StatusCode, out)
		}
	}
}

func checkSidecarVeilAndMultiDialect(t *testing.T) {
	t.Helper()
	r, relaySrv := newSimRelay(t)
	r.veiled = "applied"
	s, err := configure(options{upstream: relaySrv.URL, key: "sk_test", pins: simWritePins(t), env: "dev", floor: "tee", dev: true, privacyVeil: true})
	if err != nil {
		t.Fatal(err)
	}
	sc := httptest.NewServer(s)
	defer sc.Close()

	for _, c := range []struct{ path, body, veiled string }{
		{"/v1/messages", `{"model":"stub","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, "applied"},
		{"/v1/responses", `{"model":"stub","input":"hi"}`, "applied"},
		{"/v1/messages/count_tokens", `{"model":"stub","messages":[{"role":"user","content":"hi"}]}`, ""},
		{"/v1/chat/compact", `{"model":"stub","messages":[{"role":"user","content":"hi"}]}`, "applied"},
	} {
		r.mu.Lock()
		r.veiled = c.veiled
		r.mu.Unlock()
		if resp, out := post(t, sc.URL, c.path, c.body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.path, resp.StatusCode, out)
		}
	}
	r.mu.Lock()
	r.veiled = ""
	r.mu.Unlock()
	if resp, out := post(t, sc.URL, "/v1/messages", `{"model":"stub","input":"hi"}`); resp.StatusCode != 502 || !strings.Contains(out, "privacy_veil_missing") {
		t.Fatalf("unveiled reply: %d %s", resp.StatusCode, out)
	}
	if resp, out := post(t, sc.URL, "/v1/chat/completions", `{"model":"stub","privacy_veil":false}`); resp.StatusCode != 400 || !strings.Contains(out, "privacy_veil_required") {
		t.Fatalf("veil false: %d %s", resp.StatusCode, out)
	}
	checkSidecarVeilOnlyAndE2EE(t, r, relaySrv.URL)
}

func checkSidecarVeilOnlyAndE2EE(t *testing.T, r *simRelay, upstream string) {
	t.Helper()
	sVeilOnly, _ := configure(options{upstream: upstream, key: "sk_test", pins: simWritePins(t), env: "dev", dev: true, privacyVeil: true})
	scVeilOnly := httptest.NewServer(sVeilOnly)
	defer scVeilOnly.Close()
	r.mu.Lock()
	r.veiled = "applied"
	r.mu.Unlock()
	if resp, out := post(t, scVeilOnly.URL, "/v1/chat/compact", `not json`); resp.StatusCode != 200 {
		t.Fatalf("veil non-json: %d %s", resp.StatusCode, out)
	}
	if resp, out := post(t, scVeilOnly.URL, "/v1/images/generations", `{"model":"stub"}`); resp.StatusCode != 400 || !strings.Contains(out, "privacy_veil_not_applicable") {
		t.Fatalf("veil images: %d %s", resp.StatusCode, out)
	}
	e2eeVeilReq, _ := http.NewRequest(http.MethodPost, scVeilOnly.URL+"/v1/chat/completions", strings.NewReader(chat))
	e2eeVeilReq.Header.Set("X-E2EE-Version", "2")
	resp, err := http.DefaultClient.Do(e2eeVeilReq)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("veil e2ee: %v", err)
	}
	resp.Body.Close()

	sPlain, _ := configure(options{upstream: upstream, key: "sk_test", pins: simWritePins(t), env: "dev", floor: "tee", dev: true})
	scPlain := httptest.NewServer(sPlain)
	defer scPlain.Close()
	req, _ := http.NewRequest(http.MethodPost, scPlain.URL+"/v1/chat/completions", strings.NewReader(`{"model":"stub","messages":[{"role":"user","content":"ab12"}]}`))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range map[string]string{"X-E2EE-Version": "2.1", "X-E2EE-Nonce": strings.Repeat("ab", 32), "X-E2EE-Timestamp": "1790000000", "X-Client-Pub-Key": "c1", "X-Model-Pub-Key": "d2", "X-E2EE-Request-Key": "0102030405"} {
		req.Header.Set(k, v)
	}
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("e2ee 2.1: %v", err)
	} else {
		resp.Body.Close()
	}
	badReq, _ := http.NewRequest(http.MethodPost, scPlain.URL+"/v1/chat/completions", strings.NewReader(chat))
	badReq.Header.Set("X-E2EE-Version", "2.1")
	badReq.Header.Add("X-E2EE-Version", "2")
	if resp, _ := http.DefaultClient.Do(badReq); resp.StatusCode != 400 {
		t.Fatalf("repeated e2ee header: %d", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
}

func checkSidecarFloorAndFlagConfig(t *testing.T) {
	t.Helper()
	checkSidecarFloorHelpers(t)
	pins := simWritePins(t)
	for _, o := range []options{
		{upstream: "https://x", pins: pins, env: "prod"},
		{upstream: "https://x", key: "sk", pins: pins, env: "staging"},
		{upstream: "https://x", key: "sk", pins: pins, env: "prod", floor: "secret"},
		{upstream: "x", key: "sk", pins: pins, env: "prod"},
		{upstream: "https://x", key: "sk", pins: pins, pinsCommit: strings.Repeat("ab", 20), env: "prod"},
		{upstream: "https://x", key: "sk", pins: "https://raw.githubusercontent.com/x", env: "prod"},
		{upstream: "https://x", key: "sk", pins: filepath.Join(t.TempDir(), "missing.json"), env: "prod"},
		{upstream: "https://x", key: "sk", pinsCommit: "main", env: "prod"},
	} {
		if _, err := configure(o); err == nil {
			t.Errorf("configure(%+v) unexpectedly succeeded", o)
		}
	}
	u, _ := url.Parse(defaultUpstream)
	if s, err := configure(options{upstream: u.String(), key: "sk", pins: pins, env: "prod", floor: "tee"}); err != nil || s.floor != "tee" || defaultUpstream != "https://inference.trymorse.ai" {
		t.Fatalf("valid prod configure: %+v %v", s, err)
	}
	key := "sk_morse_secret_env"
	var help strings.Builder
	fs := flag.NewFlagSet("morse-seal", flag.ContinueOnError)
	fs.SetOutput(&help)
	fs.Var(unprinted{&key}, "key", "sk_ API key")
	if err := fs.Parse([]string{"-nope"}); err == nil || strings.Contains(help.String(), "sk_morse") {
		t.Errorf("help leaked key: %s", help.String())
	}
	if err := fs.Parse([]string{"-key", "sk_morse_from_flag"}); err != nil || key != "sk_morse_from_flag" {
		t.Errorf("-key set failed: %q %v", key, err)
	}
}

func checkSidecarFloorHelpers(t *testing.T) {
	t.Helper()
	for _, in := range []string{`{"model":"stub","provider":{"min_privacy":"anon"}}`, `{"model":"stub","provider":{"min_privacy":"e2ee"}}`, `{"model":"stub","provider":null}`, `{"model":"stub"}`} {
		if _, err := withFloor([]byte(in), "tee"); err != nil {
			t.Errorf("withFloor(%s): %v", in, err)
		}
	}
	if _, err := withFloor([]byte(`[1]`), "tee"); err == nil {
		t.Error("withFloor accepted array")
	}
	if _, err := withFloor([]byte(`{"provider":"tee"}`), "tee"); err == nil {
		t.Error("withFloor accepted string provider")
	}
	if ask, body, err := withVeil([]byte(`{"model":"stub","privacy_veil":null}`), false); err != nil || ask != nil || string(body) != `{"model":"stub"}` {
		t.Errorf("withVeil null: %s %s %v", ask, body, err)
	}
}

func TestMorseSealSidecarEndToEndScenarios(t *testing.T) {
	t.Run("routes", checkSidecarRouteClassification)
	t.Run("plain routes arrive without a body", checkSidecarPlainRoutesArriveWithoutABody)
	t.Run("sealing and refusals", checkSidecarSealingAndRefusals)
	t.Run("attestation and guards", checkSidecarAttestationAndGuards)
	t.Run("veil and multi-dialect", checkSidecarVeilAndMultiDialect)
	t.Run("floor and flags", checkSidecarFloorAndFlagConfig)
}
