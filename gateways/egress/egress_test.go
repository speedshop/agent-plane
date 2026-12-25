package egress_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/egress"
)

func TestBearerStandInProxiesThroughBrokerAndNoSecretLeak(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-0123456789abcdef"
		standInToken = "ap_si_test_bearer_token_abcdef0123456789"
	)

	var brokerCalled atomic.Bool
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerCalled.Store(true)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/stand_ins/proxy" {
			t.Errorf("unexpected broker request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+brokerToken {
			t.Errorf("broker got wrong service token: %q", got)
		}
		if got := r.Header.Get("X-Agent-Plane-Stand-In-Token"); got != standInToken {
			t.Errorf("expected stand_in_token %q, got %q", standInToken, got)
		}
		if got := r.Header.Get("X-Agent-Plane-Repository"); got != "" {
			t.Errorf("expected no X-Agent-Plane-Repository header, got %q", got)
		}
		if got := r.Header.Get("X-Agent-Plane-Target-Method"); got != http.MethodPost {
			t.Errorf("expected target method POST, got %q", got)
		}
		if got := r.Header.Get("X-Agent-Plane-Auth-Mode"); got != "bearer" {
			t.Errorf("expected auth mode bearer, got %q", got)
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":42,"echo":` + string(body) + `}`))
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, err := http.NewRequest(http.MethodPost, proxy.URL+"/repos/acme/web-app/pulls", strings.NewReader(`{"title":"hello"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-bearer")
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(respBody))
	}
	if !brokerCalled.Load() {
		t.Fatalf("expected broker /v1/stand_ins/proxy to be called")
	}
	if strings.Contains(logs.String(), standInToken) {
		t.Fatalf("logs leaked stand-in token: %s", logs.String())
	}
}

func TestEgressRequiresSandboxAttestation(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-attestation"
		standInToken = "ap_si_attestation_test_token_0123456789"
		attestation  = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFwLWVncmVzcytqd3QifQ.eyJzdWIiOiJzYngtaWRlbnRpdHkifQ.c2ln"
	)

	var brokerCalled atomic.Bool
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerCalled.Store(true)
		if got := r.Header.Get("X-Agent-Plane-Sandbox-Attestation"); got != attestation {
			t.Errorf("expected sandbox_attestation %q, got %q", attestation, got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	reqNoAttest, _ := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", nil)
	reqNoAttest.Header.Set("Authorization", "Bearer "+standInToken)
	respNoAttest, err := http.DefaultClient.Do(reqNoAttest)
	if err != nil {
		t.Fatalf("Do without attestation: %v", err)
	}
	respNoAttest.Body.Close()
	if respNoAttest.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without attestation, got %d", respNoAttest.StatusCode)
	}
	if brokerCalled.Load() {
		t.Fatalf("expected broker not to be called without attestation")
	}

	reqAttest, _ := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", nil)
	reqAttest.Header.Set("Authorization", "Bearer "+standInToken)
	reqAttest.Header.Set("X-Agent-Plane-Sandbox-Attestation", attestation)
	respAttest, err := http.DefaultClient.Do(reqAttest)
	if err != nil {
		t.Fatalf("Do with attestation: %v", err)
	}
	respAttest.Body.Close()
	if respAttest.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with attestation, got %d", respAttest.StatusCode)
	}
	if !brokerCalled.Load() {
		t.Fatalf("expected broker to be called with attestation")
	}
	if strings.Contains(logs.String(), attestation) {
		t.Fatalf("logs leaked sandbox attestation: %s", logs.String())
	}
}

func TestBasicAuthGitPushProxiesThroughBroker(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-basic-0123456789"
		standInToken = "ap_si_git_push_token_0123456789abcdef"
	)

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/stand_ins/proxy" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("X-Agent-Plane-Stand-In-Token"); got != standInToken {
			t.Errorf("wrong stand_in_token: %q", got)
		}
		if got := r.Header.Get("X-Agent-Plane-Repository"); got != "" {
			t.Errorf("expected no X-Agent-Plane-Repository header, got %q", got)
		}
		if got := r.Header.Get("X-Agent-Plane-Auth-Mode"); got != "basic" {
			t.Errorf("expected auth mode basic, got %q", got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-pack"))
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/acme/web-app.git/git-receive-pack", strings.NewReader("packdata"))
	req.SetBasicAuth("x-access-token", standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-basic")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if strings.Contains(logs.String(), standInToken) {
		t.Fatalf("logs leaked credentials: %s", logs.String())
	}
}

func TestBrokerOverUnixSocket(t *testing.T) {
	const (
		brokerToken  = "broker-unix-token-0123456789abcdef0123456789"
		standInToken = "ap_si_unix_socket_token_0123456789"
	)

	sockPath := filepath.Join(t.TempDir(), "broker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	brokerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/stand_ins/proxy" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = brokerSrv.Serve(ln) }()
	defer brokerSrv.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   "unix://" + sockPath,
		BrokerToken: brokerToken,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", nil)
	req.Header.Set("Authorization", "Bearer "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-unix")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via unix socket broker, got %d", resp.StatusCode)
	}
}

func TestFailsClosedOnBrokerRefusalUnreachableAndBadAuth(t *testing.T) {
	const (
		brokerToken  = "broker-fail-closed-example-token"
		standInToken = "ap_si_fail_closed_example"
	)

	refusingBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"sandbox_identity_mismatch"}`))
	}))
	defer refusingBroker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: brokerToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	resp, err := http.Get(proxy.URL + "/repos/acme/web-app")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing auth, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", nil)
	req.Header.Set("Authorization", "Bearer ghp_not_a_stand_in")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-stand-in token, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/other-repo", nil)
	req.Header.Set("Authorization", "Bearer "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-refusal")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on broker refusal, got %d", resp.StatusCode)
	}
	if strings.Contains(string(body), standInToken) || strings.Contains(logs.String(), standInToken) {
		t.Fatalf("stand-in token leaked in response or logs")
	}

	deadBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadBroker.URL
	deadBroker.Close()

	hDead, err := egress.NewHandler(egress.Config{
		BrokerURL:   deadURL,
		BrokerToken: brokerToken,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler dead: %v", err)
	}
	deadProxy := httptest.NewServer(hDead)
	defer deadProxy.Close()

	req, _ = http.NewRequest(http.MethodGet, deadProxy.URL+"/repos/acme/web-app", nil)
	req.Header.Set("Authorization", "Bearer "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-dead")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do dead: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when broker unreachable, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, proxy.URL+"/acme/web-app.git/info/refs?service=git-receive-pack", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do git info/refs: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated git info/refs, got %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("expected WWW-Authenticate Basic header, got %q", resp.Header.Get("WWW-Authenticate"))
	}
}

func TestDoesNotFollowBrokerRedirects(t *testing.T) {
	const (
		brokerToken  = "broker-redirect-token-0123456789abcdef"
		standInToken = "ap_si_redirect_token_0123456789abcdef"
	)

	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", nil)
	req.Header.Set("Authorization", "Bearer "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-redirect")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 passed through, got %d", resp.StatusCode)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("proxy must not follow redirects with credentials")
	}
}

func TestHealthEndpoint(t *testing.T) {
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   "http://127.0.0.1:4060",
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	resp, err := http.Get(proxy.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	var payload map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if payload["status"] != "ok" {
		t.Fatalf("expected status=ok, got %v", payload)
	}

	postResp, err := http.Post(proxy.URL+"/health", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /health: %v", err)
	}
	defer postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected POST /health without auth to be 403, got %d", postResp.StatusCode)
	}
}

func TestTokenSchemeStandInForGhCLI(t *testing.T) {
	const standInToken = "ap_si_ghtoken1234567890"

	var targetEndpoint, targetPath, targetURL string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetEndpoint = r.Header.Get("X-Agent-Plane-Target-Endpoint")
		targetPath = r.Header.Get("X-Agent-Plane-Target-Path")
		targetURL = r.Header.Get("X-Agent-Plane-Target-URL")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"repository":{"milestones":{"nodes":[]}}}}`)
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query($owner:String!,$repo:String!){repository(owner:$owner,name:$repo){id}}","variables":{"owner":"puma","repo":"puma"}}`))
	req.Header.Set("Authorization", "token "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for token scheme, got %d", resp.StatusCode)
	}
	if targetURL != "" {
		t.Fatalf("expected no X-Agent-Plane-Target-URL header, got %q", targetURL)
	}
	if targetEndpoint != "api" || targetPath != "/graphql" {
		t.Fatalf("expected endpoint=api path=/graphql, got endpoint=%q path=%q", targetEndpoint, targetPath)
	}
}

func TestEgressReturnsJSONErrorsForAPIEndpoints(t *testing.T) {
	const standInToken = "ap_si_json_errors_0123456789abcdef"

	refusingBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"sandbox_identity_mismatch"}`))
	}))
	defer refusingBroker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/api/v3/search/issues?q=is:open", nil)
	req.Header.Set("Authorization", "token "+standInToken)
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("expected application/json Content-Type on API error, got %q (body=%q)", ct, string(body))
	}
	var parsed map[string]string
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("expected valid JSON error body, got %q (err=%v)", string(body), err)
	}
	if parsed["message"] == "" {
		t.Fatalf("expected non-empty message field in JSON error body, got %v", parsed)
	}
}

func TestEgressForwardsWithoutPathOrGraphQLParsing(t *testing.T) {
	const standInToken = "ap_si_no_path_parsing_0123456789abcdef"

	var lastRepoHeader string
	var lastIdentityHeader string
	var lastUpstreamScopedHeader string
	var lastTargetEndpoint string
	var lastTargetPath string
	var lastTargetURL string
	var brokerHits atomic.Int32

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerHits.Add(1)
		lastRepoHeader = r.Header.Get("X-Agent-Plane-Repository")
		lastIdentityHeader = r.Header.Get("X-Agent-Plane-Identity-Check")
		lastUpstreamScopedHeader = r.Header.Get("X-Agent-Plane-GraphQL-Upstream-Scoped")
		lastTargetEndpoint = r.Header.Get("X-Agent-Plane-Target-Endpoint")
		lastTargetPath = r.Header.Get("X-Agent-Plane-Target-Path")
		lastTargetURL = r.Header.Get("X-Agent-Plane-Target-URL")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	cases := []struct {
		name         string
		method       string
		path         string
		body         string
		wantEndpoint string
		wantPath     string
	}{
		{
			name:         "ghsa private fork rest",
			method:       http.MethodGet,
			path:         "/api/v3/repos/puma/puma-ghsa-1234/pulls",
			wantEndpoint: "api",
			wantPath:     "/repos/puma/puma-ghsa-1234/pulls",
		},
		{
			name:         "multi-repo graphql query",
			method:       http.MethodPost,
			path:         "/api/graphql",
			body:         `{"query":"query { a: repository(owner: \"puma\", name: \"puma\") { id } b: repository(owner: \"puma\", name: \"puma-ghsa-1234\") { id } }"}`,
			wantEndpoint: "api",
			wantPath:     "/graphql",
		},
		{
			name:         "org search graphql query",
			method:       http.MethodPost,
			path:         "/api/graphql",
			body:         `{"query":"query { search(type: ISSUE, query: \"org:puma is:pr\", first: 5) { issueCount } }"}`,
			wantEndpoint: "api",
			wantPath:     "/graphql",
		},
		{
			name:         "user endpoint",
			method:       http.MethodGet,
			path:         "/api/v3/user",
			wantEndpoint: "api",
			wantPath:     "/user",
		},
		{
			name:         "api v3 root without trailing slash",
			method:       http.MethodGet,
			path:         "/api/v3",
			wantEndpoint: "api",
			wantPath:     "/",
		},
		{
			name:         "percent-encoded branch slash preserved",
			method:       http.MethodGet,
			path:         "/api/v3/repos/puma/puma/branches/fix%2Fsecurity-505",
			wantEndpoint: "api",
			wantPath:     "/repos/puma/puma/branches/fix%2Fsecurity-505",
		},
		{
			name:         "percent-encoded space preserved",
			method:       http.MethodGet,
			path:         "/api/v3/repos/puma/puma/contents/docs/my%20file.md",
			wantEndpoint: "api",
			wantPath:     "/repos/puma/puma/contents/docs/my%20file.md",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rdr io.Reader
			if tc.body != "" {
				rdr = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, proxy.URL+tc.path, rdr)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "token "+standInToken)
			req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-no-parse")
			req.Header.Set("X-Agent-Plane-Repository", "spoofed/repo")
			req.Header.Set("X-Agent-Plane-Identity-Check", "true")
			req.Header.Set("X-Agent-Plane-GraphQL-Upstream-Scoped", "true")

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 forwarded to broker, got %d", resp.StatusCode)
			}
			if lastTargetURL != "" {
				t.Fatalf("expected no X-Agent-Plane-Target-URL header, got %q", lastTargetURL)
			}
			if lastTargetEndpoint != tc.wantEndpoint || lastTargetPath != tc.wantPath {
				t.Fatalf("expected endpoint=%q path=%q, got endpoint=%q path=%q", tc.wantEndpoint, tc.wantPath, lastTargetEndpoint, lastTargetPath)
			}
			if lastRepoHeader != "" || lastIdentityHeader != "" || lastUpstreamScopedHeader != "" {
				t.Fatalf("expected no repo/identity/graphql-scoped headers forwarded to broker, got repo=%q identity=%q graphql=%q",
					lastRepoHeader, lastIdentityHeader, lastUpstreamScopedHeader)
			}
		})
	}
	if brokerHits.Load() != int32(len(cases)) {
		t.Fatalf("expected %d broker hits, got %d", len(cases), brokerHits.Load())
	}
}
