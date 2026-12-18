package mcp_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/speedshop/agent-plane/gateways/mcp"
)

func TestHealthEndpoint(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("health check must not contact broker")
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "ap_svc_broker_health_test_token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	resp, err := http.Get(gw.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		t.Fatalf("unexpected health body: %s", string(body))
	}

	postResp, err := http.Post(gw.URL+"/health", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /health: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /health, got %d", postResp.StatusCode)
	}
}

func TestInitializeAndToolsCallDualPrincipalProxyAndNoSecretLeak(t *testing.T) {
	const (
		serviceToken   = "ap_svc_mcp_gateway_service_token_0123456789"
		mcpToken       = "ap_mcp_session_toolkit_token_0123456789"
		exchangedToken = "ap_id_dual_principal_mcp_broker_token_987654"
	)

	var seenMethods []string
	var exchangeCount atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tokens/exchange":
			exchangeCount.Add(1)
			if got := r.Header.Get("Authorization"); got != "Bearer "+serviceToken {
				t.Errorf("exchange got wrong service token: %q", got)
			}
			var req map[string]string
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode exchange body: %v", err)
			}
			if req["session_token"] != mcpToken || req["target_audience"] != "broker" {
				t.Errorf("unexpected exchange payload: %+v", req)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": exchangedToken})
		case "/v1/mcp/proxy":
			if got := r.Header.Get("Authorization"); got != "Bearer "+exchangedToken {
				t.Errorf("proxy must present dual-principal exchanged token, got %q", got)
			}
			if got := r.Header.Get("X-Agent-Plane-Toolkit"); got != "sentry" {
				t.Errorf("proxy got wrong toolkit: %q", got)
			}
			if got := r.Header.Get("X-Agent-Plane-Mcp-Token"); got != mcpToken {
				t.Errorf("proxy got wrong mcp token header: %q", got)
			}
			var req map[string]any
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode proxy rpc: %v", err)
			}
			method, _ := req["method"].(string)
			seenMethods = append(seenMethods, method)

			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "upstream-sess-1")
			w.Header().Set("X-Agent-Plane-Allowed-Tools", `["list_*","get_issue"]`)
			w.Header().Set("X-Agent-Plane-Forbidden-Tools", `["delete_*"]`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result":  map[string]any{"ok": true, "method": method},
			})
		default:
			t.Errorf("unexpected broker request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: serviceToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	rpcCalls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_issues","arguments":{"project":"web"}}}`,
	}

	for _, payload := range rpcCalls {
		req, err := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+mcpToken)
		req.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d: %s", payload, resp.StatusCode, string(body))
		}
		if resp.Header.Get("Mcp-Session-Id") != "upstream-sess-1" {
			t.Fatalf("expected Mcp-Session-Id header preserved")
		}
	}

	if !slices.Equal(seenMethods, []string{"initialize", "notifications/initialized", "tools/call"}) {
		t.Fatalf("unexpected proxied methods: %v", seenMethods)
	}
	if exchangeCount.Load() != 3 {
		t.Fatalf("expected 3 token exchanges, got %d", exchangeCount.Load())
	}

	logged := logs.String()
	for _, secret := range []string{serviceToken, mcpToken, exchangedToken} {
		if strings.Contains(logged, secret) {
			t.Fatalf("logs leaked secret %q: %s", secret, logged)
		}
	}
}

func TestToolsListFilteringGlobsWildcardsAndForbidden(t *testing.T) {
	const (
		serviceToken   = "ap_svc_broker_filter_test_token"
		mcpToken       = "ap_mcp_filter_test_token_abcdef"
		exchangedToken = "ap_id_exchanged_filter_token_123"
	)

	cases := []struct {
		name      string
		allowed   []string
		forbidden []string
		want      []string
	}{
		{
			name:      "glob allow with forbidden override",
			allowed:   []string{"list_*", "get_issue"},
			forbidden: []string{"list_secrets"},
			want:      []string{"list_issues", "list_projects", "get_issue"},
		},
		{
			name:      "wildcard star with forbidden glob",
			allowed:   []string{"*"},
			forbidden: []string{"delete_*", "resolve_issue", "list_secrets"},
			want:      []string{"list_issues", "list_projects", "get_issue"},
		},
		{
			name:      "empty allowed fails closed",
			allowed:   []string{},
			forbidden: []string{},
			want:      []string{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/tokens/exchange" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]any{"token": exchangedToken})
					return
				}
				allowedJSON, _ := json.Marshal(tc.allowed)
				forbiddenJSON, _ := json.Marshal(tc.forbidden)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Agent-Plane-Allowed-Tools", string(allowedJSON))
				w.Header().Set("X-Agent-Plane-Forbidden-Tools", string(forbiddenJSON))
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      1,
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "list_issues", "description": "List issues"},
							{"name": "list_projects", "description": "List projects"},
							{"name": "get_issue", "description": "Get issue"},
							{"name": "delete_issue", "description": "Delete issue"},
							{"name": "resolve_issue", "description": "Resolve issue"},
							{"name": "list_secrets", "description": "Forbidden list"},
						},
					},
				})
			}))
			defer broker.Close()

			h, err := mcp.NewHandler(mcp.Config{
				BrokerURL:   broker.URL,
				BrokerToken: serviceToken,
				Logger:      log.New(io.Discard, "", 0),
			})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			gw := httptest.NewServer(h)
			defer gw.Close()

			req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Authorization", "Bearer "+mcpToken)
			req.Header.Set("Content-Type", "application/json")

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d", resp.StatusCode)
			}

			var parsed struct {
				Result struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
				t.Fatalf("decode filtered tools/list: %v", err)
			}

			got := make([]string, 0, len(parsed.Result.Tools))
			for _, tool := range parsed.Result.Tools {
				got = append(got, tool.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got tools %v, want %v", got, tc.want)
			}
		})
	}
}

func TestToolsListSSEFiltering(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tokens/exchange" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ap_id_sse_exchanged_123"})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Agent-Plane-Allowed-Tools", `["read_*"]`)
		w.Header().Set("X-Agent-Plane-Forbidden-Tools", `["delete_*"]`)
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"read_note\"},{\"name\":\"delete_note\"}]}}\n\n"))
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "ap_svc_broker_sse_token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/notes", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer ap_mcp_sse_token_12345")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"read_note"`) || strings.Contains(string(body), `"delete_note"`) {
		t.Fatalf("unexpected SSE body: %s", string(body))
	}
}

func TestBrokerOverUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "broker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	brokerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/tokens/exchange":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"token": "ap_id_unix_exchanged_123"})
			case "/v1/mcp/proxy":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = brokerSrv.Serve(ln) }()
	defer brokerSrv.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   "unix://" + sockPath,
		BrokerToken: "ap_svc_broker_unix_mcp_token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/linear", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	req.Header.Set("Authorization", "Bearer ap_mcp_unix_socket_token_123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via unix socket broker, got %d", resp.StatusCode)
	}
}

func TestFailsClosedOnBadAuthBrokerRefusalAndUnreachable(t *testing.T) {
	const (
		serviceToken = "ap_svc_broker_fail_closed_mcp_token"
		mcpToken     = "ap_mcp_fail_closed_token_12345"
	)

	refusingBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tokens/exchange" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ap_id_refusal_exchanged"})
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"tool_not_granted"}`))
	}))
	defer refusingBroker.Close()

	var logs bytes.Buffer
	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   refusingBroker.URL,
		BrokerToken: serviceToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	resp, err := http.Post(gw.URL+"/mcp/sentry", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing auth, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer ap_si_wrong_prefix")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong token prefix, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_issue"}}`))
	req.Header.Set("Authorization", "Bearer "+mcpToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on broker refusal, got %d", resp.StatusCode)
	}
	if strings.Contains(string(body), mcpToken) || strings.Contains(logs.String(), mcpToken) {
		t.Fatalf("mcp token leaked in response or logs")
	}

	deadBroker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadBroker.URL
	deadBroker.Close()

	hDead, _ := mcp.NewHandler(mcp.Config{
		BrokerURL:   deadURL,
		BrokerToken: serviceToken,
		Logger:      log.New(io.Discard, "", 0),
	})
	gwDead := httptest.NewServer(hDead)
	defer gwDead.Close()

	req, _ = http.NewRequest(http.MethodPost, gwDead.URL+"/mcp/sentry", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+mcpToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do dead: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when broker unreachable, got %d", resp.StatusCode)
	}
}

func TestDoesNotFollowBrokerRedirects(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tokens/exchange" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ap_id_redirect_exchanged"})
			return
		}
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "ap_svc_broker_redirect_test_token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	req.Header.Set("Authorization", "Bearer ap_mcp_redirect_token_12345")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 passed through, got %d", resp.StatusCode)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("gateway must not follow redirects with credentials")
	}
}

func TestUnifiedSandboxCapabilityRoutingAndToolFiltering(t *testing.T) {
	const (
		serviceToken    = "ap_svc_broker_sandbox_service_token_0123456789"
		sessionMcpToken = "ap_mcp_sandbox_session_token_abcdef123456"
		exchangedToken  = "ap_id_sandbox_exchanged_token_987654"
	)

	allSandboxTools := []string{
		"create_sandbox",
		"list_sandboxes",
		"cancel_sandbox",
		"exec",
		"read_file",
		"write_file",
		"wait_sandbox",
		"sandbox_logs",
		"read_sandbox_artifact",
	}

	var brokerToolkits []string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tokens/exchange" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": exchangedToken})
			return
		}
		if r.URL.Path != "/v1/mcp/proxy" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+exchangedToken {
			t.Errorf("broker proxy got wrong Authorization: %q", got)
		}
		brokerToolkits = append(brokerToolkits, r.Header.Get("X-Agent-Plane-Toolkit"))

		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode proxy rpc: %v", err)
		}

		allowedJSON, _ := json.Marshal(allSandboxTools)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Agent-Plane-Allowed-Tools", string(allowedJSON))
		w.Header().Set("X-Agent-Plane-Forbidden-Tools", `["cancel_sandbox"]`)

		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "tools/list":
			tools := make([]map[string]any, 0, len(allSandboxTools))
			for _, name := range allSandboxTools {
				tools = append(tools, map[string]any{"name": name, "description": "sandbox tool " + name})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"tools": tools},
			})
		case "tools/call":
			if req.Params.Name == "cancel_sandbox" || req.Params.Name == "destroy_host" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "grant_denied"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "ok:" + req.Params.Name}},
				},
			})
		default:
			t.Errorf("unexpected method: %s", req.Method)
		}
	}))
	defer broker.Close()

	var logs bytes.Buffer
	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: serviceToken,
		Logger:      log.New(&logs, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	postSandbox := func(payload string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sandbox", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+sessionMcpToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	resp, body := postSandbox(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	resp, body = postSandbox(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	gotTools := make([]string, 0, len(listResp.Result.Tools))
	for _, tool := range listResp.Result.Tools {
		gotTools = append(gotTools, tool.Name)
	}
	wantTools := []string{
		"create_sandbox",
		"list_sandboxes",
		"exec",
		"read_file",
		"write_file",
		"wait_sandbox",
		"sandbox_logs",
		"read_sandbox_artifact",
	}
	if !slices.Equal(gotTools, wantTools) {
		t.Fatalf("filtered sandbox tools = %v, want %v", gotTools, wantTools)
	}

	for i, tool := range []string{"create_sandbox", "exec", "read_file", "write_file", "wait_sandbox", "sandbox_logs", "read_sandbox_artifact", "list_sandboxes"} {
		payload := `{"jsonrpc":"2.0","id":` + strconv.Itoa(3+i) + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
		resp, body = postSandbox(payload)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tools/call %s expected 200, got %d: %s", tool, resp.StatusCode, string(body))
		}
	}

	resp, _ = postSandbox(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"cancel_sandbox","arguments":{"sandbox_id":"sbx-1"}}}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forbidden cancel_sandbox, got %d", resp.StatusCode)
	}

	resp, _ = postSandbox(`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"destroy_host","arguments":{}}}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted tool, got %d", resp.StatusCode)
	}

	for _, tk := range brokerToolkits {
		if tk != "sandbox" {
			t.Fatalf("expected broker toolkit=sandbox, got %q", tk)
		}
	}
	logged := logs.String()
	for _, secret := range []string{serviceToken, sessionMcpToken, exchangedToken} {
		if strings.Contains(logged, secret) {
			t.Fatalf("logs leaked secret %q", secret)
		}
	}
}

func TestHandlerHoldsAndRetriesRequestableToolApproval(t *testing.T) {
	const (
		serviceToken   = "ap_svc_gateway_hold_test"
		sessionToken   = "ap_id_session_hold_test"
		exchangedToken = "ap_id_exchanged_hold_test"
		requestID      = "req_hold_retry_001"
	)

	var proxyCalls int
	var pollCalls int

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/tokens/exchange":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": exchangedToken})
		case r.URL.Path == "/v1/mcp/proxy":
			proxyCalls++
			if proxyCalls == 1 {
				if got := r.Header.Get("X-Agent-Plane-Hold-Approval"); got != "1" {
					t.Errorf("first proxy call missing X-Agent-Plane-Hold-Approval: 1, got %q", got)
				}
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":        "approval_required",
					"request_id":   requestID,
					"approval_url": "https://broker.tail6cc978.ts.net/approvals/" + requestID,
				})
				return
			}
			if got := r.Header.Get("X-Agent-Plane-Hold-Approval"); got != "" {
				t.Errorf("retry proxy call should not send hold header, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      42,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "merged"}}},
			})
		case r.URL.Path == "/v1/access_requests/"+requestID:
			if got := r.Header.Get("Authorization"); got != "Bearer "+exchangedToken {
				t.Errorf("access request poll got wrong auth: %q", got)
			}
			pollCalls++
			status := "pending"
			if pollCalls >= 2 {
				status = "approved"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request_id": requestID,
				"status":     status,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:            broker.URL,
		BrokerToken:          serviceToken,
		ApprovalPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/mcp/github", strings.NewReader(`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"merge_pull_request","arguments":{"pull_number":7}}}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after approval retry, got %d: %s", resp.StatusCode, string(body))
	}
	if proxyCalls != 2 {
		t.Fatalf("expected 2 proxy calls (initial + retry), got %d", proxyCalls)
	}
	if pollCalls < 2 {
		t.Fatalf("expected >= 2 access request polls, got %d", pollCalls)
	}
	if !strings.Contains(string(body), "merged") {
		t.Fatalf("unexpected response body: %s", string(body))
	}
}
