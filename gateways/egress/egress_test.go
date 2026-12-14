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
