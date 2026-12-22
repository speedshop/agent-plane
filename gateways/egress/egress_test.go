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
		if got := r.Header.Get("X-Agent-Plane-Repository"); got != "acme/web-app" {
			t.Errorf("expected repository acme/web-app, got %q", got)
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
		UpstreamURL: "https://api.github.com",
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
		UpstreamURL: "https://api.github.com",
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
		if got := r.Header.Get("X-Agent-Plane-Repository"); got != "acme/web-app" {
			t.Errorf("expected derived repo acme/web-app, got %q", got)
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
		UpstreamURL: "https://github.com",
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
		UpstreamURL: "https://api.github.com",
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
		_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
	}))
	defer refusingBroker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: "https://api.github.com",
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
		UpstreamURL: "https://api.github.com",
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
		UpstreamURL: "https://api.github.com",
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

	var brokerRepo string
	var targetURL string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerRepo = r.Header.Get("X-Agent-Plane-Repository")
		targetURL = r.Header.Get("X-Agent-Plane-Target-URL")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"repository":{"milestones":{"nodes":[]}}}}`)
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: "https://api.github.com",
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
	if brokerRepo != "puma/puma" {
		t.Fatalf("expected GraphQL repository puma/puma, got %q", brokerRepo)
	}
	if !strings.HasSuffix(targetURL, "/api/graphql") {
		t.Fatalf("expected /api/graphql target URL, got %q", targetURL)
	}
}

func TestGhCLIRepositoryNetworkAndIdentityCheck(t *testing.T) {
	const standInToken = "ap_si_gh_cli_repo_network_0123456789abcdef"

	var lastRepo string
	var lastIdentityCheck string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastRepo = r.Header.Get("X-Agent-Plane-Repository")
		lastIdentityCheck = r.Header.Get("X-Agent-Plane-Identity-Check")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: "https://github.com",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req1, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query RepositoryNetwork($repo_0_owner:String!,$repo_0_name:String!){repo_0:repository(owner:$repo_0_owner,name:$repo_0_name){id}}","variables":{"repo_0_owner":"puma","repo_0_name":"puma"}}`))
	req1.Header.Set("Authorization", "token "+standInToken)
	req1.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("Do req1: %v", err)
	}
	_ = resp1.Body.Close()
	if lastRepo != "puma/puma" {
		t.Fatalf("expected repo_0_owner/repo_0_name to resolve puma/puma, got %q", lastRepo)
	}

	req2, _ := http.NewRequest(http.MethodGet, proxy.URL+"/api/v3/", nil)
	req2.Header.Set("Authorization", "token "+standInToken)
	req2.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("Do req2: %v", err)
	}
	_ = resp2.Body.Close()
	if lastIdentityCheck != "true" {
		t.Fatalf("expected X-Agent-Plane-Identity-Check=true for GET /api/v3/, got %q", lastIdentityCheck)
	}

	req3, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query UserCurrent{viewer{login}}"}`))
	req3.Header.Set("Authorization", "token "+standInToken)
	req3.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("Do req3: %v", err)
	}
	_ = resp3.Body.Close()
	if lastIdentityCheck != "true" {
		t.Fatalf("expected X-Agent-Plane-Identity-Check=true for viewer GraphQL query, got %q", lastIdentityCheck)
	}

	lastRepo = ""
	lastIdentityCheck = ""
	req4, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query IssueSearch($query:String!){search(type:ISSUE,query:$query,first:2){nodes{... on Issue{number}}}}","variables":{"query":"repo:puma/puma is:issue state:open"}}`))
	req4.Header.Set("Authorization", "token "+standInToken)
	req4.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatalf("Do req4: %v", err)
	}
	_ = resp4.Body.Close()
	if lastRepo != "puma/puma" {
		t.Fatalf("expected search query repo:puma/puma to resolve puma/puma, got %q", lastRepo)
	}

	lastRepo = ""
	lastIdentityCheck = ""
	req5, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query Issue_fields{Issue: __type(name: \"Issue\"){fields(includeDeprecated: true){name}}}"}`))
	req5.Header.Set("Authorization", "token "+standInToken)
	req5.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp5, err := http.DefaultClient.Do(req5)
	if err != nil {
		t.Fatalf("Do req5: %v", err)
	}
	_ = resp5.Body.Close()
	if resp5.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for GraphQL __type introspection, got %d", resp5.StatusCode)
	}
	if lastIdentityCheck != "true" {
		t.Fatalf("expected X-Agent-Plane-Identity-Check=true for GraphQL __type introspection, got %q", lastIdentityCheck)
	}
}

func TestSearchEndpointsAndRepoIsolation(t *testing.T) {
	const standInToken = "ap_si_gh_search_isolation_0123456789abcdef"

	var lastRepo string
	var lastTargetURL string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastRepo = r.Header.Get("X-Agent-Plane-Repository")
		lastTargetURL = r.Header.Get("X-Agent-Plane-Target-URL")
		if lastRepo != "acme/web-app" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: "https://github.com",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	doReq := func(method, path, body string) *http.Response {
		t.Helper()
		lastRepo = ""
		lastTargetURL = ""
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, proxy.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "token "+standInToken)
		req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-search")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, path, err)
		}
		return resp
	}

	resp := doReq(http.MethodPost, "/api/graphql", `{"query":"query PullRequestSearch($q:String!,$limit:Int!){search(type:ISSUE,query:$q,first:$limit){nodes{... on PullRequest{number}}}}","variables":{"q":"repo:acme/web-app is:pr state:open","limit":30}}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastRepo != "acme/web-app" {
		t.Fatalf("expected GraphQL $q search to resolve acme/web-app (200), got status=%d repo=%q", resp.StatusCode, lastRepo)
	}

	resp = doReq(http.MethodPost, "/api/graphql", `{"query":"query { search(type: ISSUE, query: \"repo:acme/web-app is:pr\", first: 5) { issueCount } }"}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastRepo != "acme/web-app" {
		t.Fatalf("expected inline GraphQL search to resolve acme/web-app (200), got status=%d repo=%q", resp.StatusCode, lastRepo)
	}

	resp = doReq(http.MethodGet, "/api/v3/search/issues?q=repo:acme/web-app+is:open+is:pr", "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastRepo != "acme/web-app" {
		t.Fatalf("expected REST /api/v3/search/issues to resolve acme/web-app (200), got status=%d repo=%q", resp.StatusCode, lastRepo)
	}
	if !strings.HasPrefix(lastTargetURL, "https://api.github.com/search/issues?") {
		t.Fatalf("expected api.github.com/search/issues target, got %q", lastTargetURL)
	}

	resp = doReq(http.MethodGet, "/search/issues?q=repo:acme/web-app+is:issue", "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastRepo != "acme/web-app" {
		t.Fatalf("expected REST /search/issues to resolve acme/web-app (200), got status=%d repo=%q", resp.StatusCode, lastRepo)
	}
	if !strings.HasPrefix(lastTargetURL, "https://api.github.com/search/issues?") {
		t.Fatalf("expected api.github.com/search/issues target, got %q", lastTargetURL)
	}

	resp = doReq(http.MethodPost, "/api/graphql", `{"query":"query PullRequestSearch($q:String!){search(type:ISSUE,query:$q,first:5){issueCount}}","variables":{"q":"repo:acme/web-app \"fix OR retry\""}}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || lastRepo != "acme/web-app" {
		t.Fatalf("expected quoted OR inside phrase to be allowed (200), got status=%d repo=%q", resp.StatusCode, lastRepo)
	}

	unsafeQueries := []string{
		"-repo:acme/web-app is:pr",
		"NOT repo:acme/web-app is:pr",
		"repo:acme/web-app OR is:pr",
		"is:pr or repo:acme/web-app",
		"repo:acme/web-app || is:pr",
		"repo:acme/web-app repo:acme/secret",
		`"repo:acme/web-app" secret`,
		"org:acme is:pr",
		"is:pr state:open",
	}
	for _, q := range unsafeQueries {
		payload, _ := json.Marshal(map[string]any{
			"query":     `query PullRequestSearch($q:String!){search(type:ISSUE,query:$q,first:5){issueCount}}`,
			"variables": map[string]any{"q": q},
		})
		resp = doReq(http.MethodPost, "/api/graphql", string(payload))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || lastRepo != "" {
			t.Fatalf("unsafe GraphQL search %q must be rejected (403, empty repo), got status=%d repo=%q", q, resp.StatusCode, lastRepo)
		}

		resp = doReq(http.MethodGet, "/api/v3/search/issues?q="+strings.ReplaceAll(strings.ReplaceAll(q, " ", "+"), `"`, "%22"), "")
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || lastRepo != "" {
			t.Fatalf("unsafe REST search %q must be rejected (403, empty repo), got status=%d repo=%q", q, resp.StatusCode, lastRepo)
		}
	}

	resp = doReq(http.MethodPost, "/api/graphql", `{"query":"mutation($q:String!){search(type:ISSUE,query:$q,first:1){issueCount}}","variables":{"q":"repo:acme/web-app"}}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || lastRepo != "" {
		t.Fatalf("mutation smuggling search variable must be rejected, got status=%d repo=%q", resp.StatusCode, lastRepo)
	}
}

func TestEgressReturnsJSONErrorsForAPIEndpoints(t *testing.T) {
	const standInToken = "ap_si_json_errors_0123456789abcdef"

	refusingBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
	}))
	defer refusingBroker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: "https://github.com",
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

func TestGraphQLUpstreamScopedMutationsAndConflictFailClosed(t *testing.T) {
	const standInToken = "ap_si_graphql_mutation_0123456789abcdef"

	var lastRepo string
	var lastUpstreamScoped string
	var lastBody string
	var brokerHits atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerHits.Add(1)
		lastRepo = r.Header.Get("X-Agent-Plane-Repository")
		lastUpstreamScoped = r.Header.Get("X-Agent-Plane-GraphQL-Upstream-Scoped")
		b, _ := io.ReadAll(r.Body)
		lastBody = string(b)
		if lastRepo == "" && lastUpstreamScoped != "true" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
			return
		}
		if lastRepo != "" && lastRepo != "acme/web-app" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"createPullRequest":{"pullRequest":{"url":"https://github.com/acme/web-app/pull/1"}}}}`))
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: "https://github.com",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	doReq := func(method, path, body string, extraHeaders map[string]string) *http.Response {
		t.Helper()
		lastRepo = ""
		lastUpstreamScoped = ""
		lastBody = ""
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, proxy.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "token "+standInToken)
		req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gql-mutation")
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, path, err)
		}
		return resp
	}

	prCreateBody := `{"query":"mutation PullRequestCreate($input:CreatePullRequestInput!){createPullRequest(input:$input){pullRequest{url}}}","variables":{"input":{"repositoryId":"R_kgDO123456","baseRefName":"main","headRefName":"feat/test","title":"Test PR"}}}`
	for _, path := range []string{"/api/graphql", "/graphql"} {
		resp := doReq(http.MethodPost, path, prCreateBody, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for PullRequestCreate on %s, got %d", path, resp.StatusCode)
		}
		if lastRepo != "" {
			t.Fatalf("expected empty X-Agent-Plane-Repository for node-ID mutation on %s, got %q", path, lastRepo)
		}
		if lastUpstreamScoped != "true" {
			t.Fatalf("expected X-Agent-Plane-GraphQL-Upstream-Scoped=true on %s, got %q", path, lastUpstreamScoped)
		}
		if lastBody != prCreateBody {
			t.Fatalf("expected request body preserved on %s, got %q", path, lastBody)
		}
	}

	resp := doReq(http.MethodGet, "/api/v3/search/issues?q=is:open", "", map[string]string{
		"X-Agent-Plane-GraphQL-Upstream-Scoped": "true",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed upstream-scoped header on non-GraphQL path, got %d", resp.StatusCode)
	}
	if lastUpstreamScoped != "" {
		t.Fatalf("expected spoofed X-Agent-Plane-GraphQL-Upstream-Scoped to be stripped, got %q", lastUpstreamScoped)
	}

	crossRepoBody := `{"query":"mutation($owner:String!,$repo:String!){repository(owner:$owner,name:$repo){id}}","variables":{"owner":"acme","repo":"other-repo"}}`
	resp = doReq(http.MethodPost, "/api/graphql", crossRepoBody, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || lastRepo != "acme/other-repo" || lastUpstreamScoped != "" {
		t.Fatalf("expected explicit cross-repo GraphQL to extract acme/other-repo and return 403, got status=%d repo=%q upstreamScoped=%q", resp.StatusCode, lastRepo, lastUpstreamScoped)
	}

	hitsBeforeConflict := brokerHits.Load()
	conflictIndexedBody := `{"query":"query($repo_0_owner:String!,$repo_0_name:String!,$repo_1_owner:String!,$repo_1_name:String!){a:repository(owner:$repo_0_owner,name:$repo_0_name){id} b:repository(owner:$repo_1_owner,name:$repo_1_name){id}}","variables":{"repo_0_owner":"acme","repo_0_name":"web-app","repo_1_owner":"acme","repo_1_name":"other-repo"}}`
	resp = doReq(http.MethodPost, "/api/graphql", conflictIndexedBody, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for multi-repo indexed GraphQL query, got %d", resp.StatusCode)
	}
	if brokerHits.Load() != hitsBeforeConflict {
		t.Fatalf("expected conflicting multi-repo GraphQL query to be rejected before broker")
	}

	conflictInlineBody := `{"query":"query { a: repository(owner: \"acme\", name: \"web-app\") { id } b: repository(owner: \"acme\", name: \"other-repo\") { id } }"}`
	resp = doReq(http.MethodPost, "/api/graphql", conflictInlineBody, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for multi-repo inline GraphQL query, got %d", resp.StatusCode)
	}
	if brokerHits.Load() != hitsBeforeConflict {
		t.Fatalf("expected conflicting inline multi-repo GraphQL query to be rejected before broker")
	}

	unsafeSearchBody := `{"query":"query PullRequestSearch($q:String!){search(type:ISSUE,query:$q,first:5){issueCount}}","variables":{"q":"org:acme is:pr"}}`
	resp = doReq(http.MethodPost, "/api/graphql", unsafeSearchBody, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || lastUpstreamScoped != "" {
		t.Fatalf("expected unsafe GraphQL search to be rejected without upstream-scoped flag, got status=%d upstreamScoped=%q", resp.StatusCode, lastUpstreamScoped)
	}
}
