package egress_test

import (
	"bytes"
	"encoding/base64"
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

func TestBearerStandInSwapAndNoSecretLeak(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-0123456789abcdef"
		standInToken = "ap_si_test_bearer_token_abcdef0123456789"
		mintedSecret = "ghs_minted_installation_secret_9876543210"
	)

	var brokerCalled atomic.Bool
	var upstreamCalled atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Store(true)
		if r.Method != http.MethodPost || r.URL.Path != "/repos/acme/web-app/pulls" {
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+mintedSecret {
			t.Errorf("upstream got wrong Authorization header: %q", got)
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":42,"echo":` + string(body) + `}`))
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerCalled.Store(true)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/stand_ins/egress" {
			t.Errorf("unexpected broker request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+brokerToken {
			t.Errorf("broker got wrong service token: %q", got)
		}
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode broker body: %v", err)
		}
		if req["stand_in_token"] != standInToken {
			t.Errorf("expected stand_in_token %q, got %q", standInToken, req["stand_in_token"])
		}
		if req["repository"] != "acme/web-app" {
			t.Errorf("expected repository acme/web-app, got %q", req["repository"])
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":      true,
			"authorization":   "Bearer " + mintedSecret,
			"expires_at":      "2026-12-14T06:00:00Z",
			"repository":      "acme/web-app",
			"connection_name": "acme-github",
		})
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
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
	if !brokerCalled.Load() || !upstreamCalled.Load() {
		t.Fatalf("expected both broker and upstream to be called")
	}
	if strings.Contains(logs.String(), standInToken) {
		t.Fatalf("logs leaked stand-in token: %s", logs.String())
	}
	if strings.Contains(logs.String(), mintedSecret) {
		t.Fatalf("logs leaked minted secret: %s", logs.String())
	}
}

func TestEgressRequiresAndStripsSandboxAttestation(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-attestation"
		standInToken = "ap_si_attestation_test_token_0123456789"
		attestation  = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFwLWVncmVzcytqd3QifQ.eyJzdWIiOiJzYngtaWRlbnRpdHkifQ.c2ln"
		mintedSecret = "ghs_test_secret_0000000000"
	)

	var upstreamCalled atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled.Store(true)
		if got := r.Header.Get("X-Agent-Plane-Sandbox-Attestation"); got != "" {
			t.Errorf("attestation header leaked to upstream: %q", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var brokerCalled atomic.Bool
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		brokerCalled.Store(true)
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["sandbox_attestation"] != attestation {
			t.Errorf("expected sandbox_attestation %q, got %q", attestation, req["sandbox_attestation"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer " + mintedSecret,
		})
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	// Without X-Agent-Plane-Sandbox-Attestation: fail closed with 403 before calling broker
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
	if brokerCalled.Load() || upstreamCalled.Load() {
		t.Fatalf("expected broker and upstream not to be called without attestation")
	}

	// With X-Agent-Plane-Sandbox-Attestation: forwards to broker, strips before upstream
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
	if !brokerCalled.Load() || !upstreamCalled.Load() {
		t.Fatalf("expected broker and upstream to be called with attestation")
	}
	if strings.Contains(logs.String(), attestation) {
		t.Fatalf("logs leaked sandbox attestation: %s", logs.String())
	}
}

func TestBasicAuthGitPushSwap(t *testing.T) {
	const (
		brokerToken  = "broker-egress-service-token-basic-0123456789"
		standInToken = "ap_si_git_push_token_0123456789abcdef"
		mintedSecret = "ghs_git_push_minted_token_xyz789"
	)

	expectedBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+mintedSecret))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != expectedBasic {
			t.Errorf("expected Basic auth %q, got %q", expectedBasic, got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-pack"))
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["stand_in_token"] != standInToken {
			t.Errorf("wrong stand_in_token: %q", req["stand_in_token"])
		}
		if req["repository"] != "acme/web-app" {
			t.Errorf("expected derived repo acme/web-app, got %q", req["repository"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer " + mintedSecret,
		})
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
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
	if strings.Contains(logs.String(), standInToken) || strings.Contains(logs.String(), mintedSecret) {
		t.Fatalf("logs leaked credentials: %s", logs.String())
	}
}

func TestBrokerOverUnixSocket(t *testing.T) {
	const (
		brokerToken  = "broker-unix-token-0123456789abcdef0123456789"
		standInToken = "ap_si_unix_socket_token_0123456789"
		mintedSecret = "ghs_unix_minted_secret_0123456789"
	)

	sockPath := filepath.Join(t.TempDir(), "broker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	brokerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/stand_ins/egress" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorized":    true,
				"authorization": "Bearer " + mintedSecret,
			})
		}),
	}
	go func() { _ = brokerSrv.Serve(ln) }()
	defer brokerSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mintedSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   "unix://" + sockPath,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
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

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	// 1. Broker refuses with 403 -> proxy returns 403 and never touches upstream
	refusingBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"repository_not_authorized"}`))
	}))
	defer refusingBroker.Close()

	var logs bytes.Buffer
	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	// Missing Authorization -> 403
	resp, err := http.Get(proxy.URL + "/repos/acme/web-app")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing auth, got %d", resp.StatusCode)
	}

	// Non-stand-in bearer token -> 403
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

	// Broker 403 refusal -> 403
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

	// 2. Unreachable broker -> 502 Bad Gateway
	deadBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadBroker.URL
	deadBroker.Close()

	hDead, err := egress.NewHandler(egress.Config{
		BrokerURL:   deadURL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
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

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream should never have been contacted, got %d hits", upstreamHits.Load())
	}

	// Unauthenticated git smart HTTP request -> 401 + WWW-Authenticate: Basic so `git push` sends Basic auth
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

func TestDoesNotFollowUpstreamRedirects(t *testing.T) {
	const (
		brokerToken  = "broker-redirect-token-0123456789abcdef"
		standInToken = "ap_si_redirect_token_0123456789abcdef"
		mintedSecret = "ghs_redirect_secret_do_not_forward"
	)

	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer " + mintedSecret,
		})
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: brokerToken,
		UpstreamURL: upstream.URL,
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
	const realToken = "ghs_real_upstream_token_for_gh"

	var upstreamAuth string
	var upstreamPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		upstreamPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"repository":{"milestones":{"nodes":[]}}}}`)
	}))
	defer upstream.Close()

	var brokerRepo string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		brokerRepo = payload["repository"]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer " + realToken,
			"expires_at":    "2026-12-16T12:00:00Z",
		})
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: upstream.URL,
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
	if upstreamAuth != "Bearer "+realToken {
		t.Fatalf("expected swapped Bearer token, got %q", upstreamAuth)
	}
	if upstreamPath != "/api/graphql" {
		t.Fatalf("expected /api/graphql path, got %q", upstreamPath)
	}
}

func TestGhCLIRepositoryNetworkAndIdentityCheck(t *testing.T) {
	const standInToken = "ap_si_gh_cli_repo_network_0123456789abcdef"
	const realToken = "ghs_real_gh_cli_token_xyz"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer upstream.Close()

	var lastPayload map[string]any
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPayload = nil
		_ = json.NewDecoder(r.Body).Decode(&lastPayload)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer " + realToken,
			"expires_at":    "2026-12-16T12:00:00Z",
		})
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-service-token-0123456789abcdef",
		UpstreamURL: upstream.URL,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	// 1. gh 2.23+ RepositoryNetwork query uses repo_0_owner / repo_0_name variables
	req1, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query RepositoryNetwork($repo_0_owner:String!,$repo_0_name:String!){repo_0:repository(owner:$repo_0_owner,name:$repo_0_name){id}}","variables":{"repo_0_owner":"puma","repo_0_name":"puma"}}`))
	req1.Header.Set("Authorization", "token "+standInToken)
	req1.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("Do req1: %v", err)
	}
	_ = resp1.Body.Close()
	if got, _ := lastPayload["repository"].(string); got != "puma/puma" {
		t.Fatalf("expected repo_0_owner/repo_0_name to resolve puma/puma, got %#v", lastPayload)
	}

	// 2. gh auth status calls GET /api/v3/ (rewritten to / or /api/v3/) -> identity_check: true
	req2, _ := http.NewRequest(http.MethodGet, proxy.URL+"/api/v3/", nil)
	req2.Header.Set("Authorization", "token "+standInToken)
	req2.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("Do req2: %v", err)
	}
	_ = resp2.Body.Close()
	if idCheck, _ := lastPayload["identity_check"].(bool); !idCheck {
		t.Fatalf("expected identity_check=true for GET /api/v3/, got %#v", lastPayload)
	}

	// 3. gh auth status GraphQL viewer query -> identity_check: true
	req3, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query UserCurrent{viewer{login}}"}`))
	req3.Header.Set("Authorization", "token "+standInToken)
	req3.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("Do req3: %v", err)
	}
	_ = resp3.Body.Close()
	if idCheck, _ := lastPayload["identity_check"].(bool); !idCheck {
		t.Fatalf("expected identity_check=true for viewer GraphQL query, got %#v", lastPayload)
	}

	// 4. gh issue list / gh pr list GraphQL search query with variables.query = "repo:puma/puma is:issue state:open"
	req4, _ := http.NewRequest(http.MethodPost, proxy.URL+"/api/graphql", strings.NewReader(`{"query":"query IssueSearch($query:String!){search(type:ISSUE,query:$query,first:2){nodes{... on Issue{number}}}}","variables":{"query":"repo:puma/puma is:issue state:open"}}`))
	req4.Header.Set("Authorization", "token "+standInToken)
	req4.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation-gh")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatalf("Do req4: %v", err)
	}
	_ = resp4.Body.Close()
	if got, _ := lastPayload["repository"].(string); got != "puma/puma" {
		t.Fatalf("expected search query repo:puma/puma to resolve puma/puma, got %#v", lastPayload)
	}

	// 5. gh 2.23+ runs read-only GraphQL schema introspection (__type / __schema) before `gh issue list`
	lastPayload = nil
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
	if idCheck, _ := lastPayload["identity_check"].(bool); !idCheck {
		t.Fatalf("expected identity_check=true for GraphQL __type introspection, got %#v", lastPayload)
	}
}
