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
			want:      []string{"list_issues", "list_projects", "get_issue", "read_tool_output"},
		},
		{
			name:      "wildcard star with forbidden glob",
			allowed:   []string{"*"},
			forbidden: []string{"delete_*", "resolve_issue", "list_secrets"},
			want:      []string{"list_issues", "list_projects", "get_issue", "read_tool_output"},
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
				if r.URL.Path == "/v1/mcp/authorize" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"authorized":      true,
						"exposure":        "direct",
						"allowed_tools":   tc.allowed,
						"forbidden_tools": tc.forbidden,
					})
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
		if r.URL.Path == "/v1/mcp/authorize" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorized":      true,
				"exposure":        "direct",
				"allowed_tools":   []string{"read_*"},
				"forbidden_tools": []string{"delete_*"},
			})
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
		if r.URL.Path == "/v1/mcp/authorize" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorized":      true,
				"exposure":        "direct",
				"allowed_tools":   allSandboxTools,
				"forbidden_tools": []string{"cancel_sandbox"},
			})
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
		"read_tool_output",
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

func TestProgressiveDisclosureSearchDescribeCallAndForbidden(t *testing.T) {
	const (
		serviceToken   = "ap_svc_progressive_test_token"
		sessionToken   = "ap_mcp_progressive_session_token"
		exchangedToken = "ap_id_progressive_exchanged_token"
	)

	var upstreamToolsListHits atomic.Int32
	var seenProxiedTools []string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/tokens/exchange":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      exchangedToken,
				"session_id": "sess-prog-1",
			})
		case "/v1/mcp/authorize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorized":      true,
				"session_id":      "sess-prog-1",
				"toolkit":         "sentry",
				"exposure":        "progressive",
				"allowed_tools":   []string{"list_*", "get_issue"},
				"forbidden_tools": []string{"list_secrets", "delete_*"},
			})
		case "/v1/mcp/proxy":
			var req struct {
				ID     any    `json:"id"`
				Method string `json:"method"`
				Params struct {
					Name      string         `json:"name"`
					Arguments map[string]any `json:"arguments"`
				} `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode proxy rpc: %v", err)
			}
			w.Header().Set("X-Agent-Plane-Allowed-Tools", `["list_*","get_issue"]`)
			w.Header().Set("X-Agent-Plane-Forbidden-Tools", `["list_secrets","delete_*"]`)
			w.Header().Set("X-Agent-Plane-Mcp-Exposure", "progressive")
			switch req.Method {
			case "tools/list":
				upstreamToolsListHits.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"tools": []map[string]any{
							{"name": "list_issues", "description": "List Sentry issues in a project", "inputSchema": map[string]any{"type": "object"}},
							{"name": "list_projects", "description": "List Sentry projects", "inputSchema": map[string]any{"type": "object"}},
							{"name": "get_issue", "description": "Fetch full details for one issue", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}},
							{"name": "delete_issue", "description": "Delete an issue permanently", "inputSchema": map[string]any{"type": "object"}},
							{"name": "list_secrets", "description": "Dump secret tokens", "inputSchema": map[string]any{"type": "object"}},
						},
					},
				})
			case "tools/call":
				seenProxiedTools = append(seenProxiedTools, req.Params.Name)
				if req.Params.Name == "delete_issue" || req.Params.Name == "list_secrets" {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "grant_denied"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"content": []map[string]any{{"type": "text", "text": "issue:" + req.Params.Arguments["id"].(string)}},
					},
				})
			default:
				t.Errorf("unexpected method: %s", req.Method)
			}
		default:
			http.NotFound(w, r)
		}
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

	postRPC := func(payload string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	resp, body := postRPC(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if upstreamToolsListHits.Load() != 0 {
		t.Fatalf("progressive tools/list must not fetch upstream eagerly, got %d hits", upstreamToolsListHits.Load())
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
	var gotNames []string
	for _, tool := range listResp.Result.Tools {
		gotNames = append(gotNames, tool.Name)
	}
	wantNames := []string{"search_tools", "describe_tool", "call_tool", "read_tool_output"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("progressive tools/list = %v, want %v", gotNames, wantNames)
	}

	resp, body = postRPC(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"list"}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("search_tools expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if upstreamToolsListHits.Load() != 1 {
		t.Fatalf("expected 1 lazy upstream tools/list fetch, got %d", upstreamToolsListHits.Load())
	}
	if !strings.Contains(string(body), "list_issues") || !strings.Contains(string(body), "list_projects") {
		t.Fatalf("search_tools missing permitted tools: %s", string(body))
	}
	if strings.Contains(string(body), "list_secrets") || strings.Contains(string(body), "delete_issue") {
		t.Fatalf("search_tools leaked forbidden tools: %s", string(body))
	}

	resp, body = postRPC(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"describe_tool","arguments":{"name":"get_issue"}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("describe_tool expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if upstreamToolsListHits.Load() != 1 {
		t.Fatalf("describe_tool should reuse cached upstream tools/list, got %d hits", upstreamToolsListHits.Load())
	}
	if !strings.Contains(string(body), "Fetch full details for one issue") || !strings.Contains(string(body), "inputSchema") {
		t.Fatalf("describe_tool missing schema: %s", string(body))
	}

	resp, body = postRPC(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"describe_tool","arguments":{"name":"delete_issue"}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("describe_tool forbidden expected 200 MCP error, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"isError":true`) || strings.Contains(string(body), "Delete an issue permanently") {
		t.Fatalf("describe_tool disclosed forbidden tool: %s", string(body))
	}

	resp, body = postRPC(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"get_issue","arguments":{"id":"42"}}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("call_tool expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "issue:42") {
		t.Fatalf("call_tool unexpected body: %s", string(body))
	}

	resp, _ = postRPC(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"call_tool","arguments":{"name":"delete_issue","arguments":{}}}}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("call_tool forbidden expected 403 from Broker, got %d", resp.StatusCode)
	}
	if !slices.Equal(seenProxiedTools, []string{"get_issue", "delete_issue"}) {
		t.Fatalf("expected Broker to see unwrapped upstream tool names, got %v", seenProxiedTools)
	}
}

func TestOversizedOutputBufferingPaginationIsolationAndBounds(t *testing.T) {
	const (
		serviceToken = "ap_svc_buffer_test_token"
		tokenSessA   = "ap_mcp_buffer_session_a_12345"
		tokenSessB   = "ap_mcp_buffer_session_b_67890"
	)

	var lines []string
	for i := 0; i < 80; i++ {
		lines = append(lines, "line-"+strconv.Itoa(i)+"-"+strings.Repeat("x", 40))
	}
	largeText := strings.Join(lines, "\n")

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/tokens/exchange":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			sessID := "sess-a"
			exch := "ap_id_exchanged_sess_a"
			if req["session_token"] == tokenSessB {
				sessID = "sess-b"
				exch = "ap_id_exchanged_sess_b"
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": exch, "session_id": sessID})
		case "/v1/mcp/proxy":
			var req struct {
				ID any `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": largeText}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:              broker.URL,
		BrokerToken:            serviceToken,
		Logger:                 log.New(io.Discard, "", 0),
		MaxInlineOutputBytes:   1024,
		MaxBufferedOutputBytes: 8192,
		MaxSessionBufferBytes:  6000,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	call := func(tok, payload string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	resp, body := call(tokenSessA, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dump_logs","arguments":{}}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}

	var parsed struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode truncated response: %v", err)
	}
	if len(parsed.Result.Content) != 1 {
		t.Fatalf("expected 1 content block, got %d", len(parsed.Result.Content))
	}
	truncatedText := parsed.Result.Content[0].Text
	if len(truncatedText) > 1024 {
		t.Fatalf("truncated preview exceeded MaxInlineOutputBytes: %d > 1024", len(truncatedText))
	}
	marker := "output_id="
	idx := strings.Index(truncatedText, marker)
	if idx == -1 {
		t.Fatalf("truncated output missing output_id: %s", truncatedText)
	}
	rest := truncatedText[idx+len(marker):]
	end := strings.IndexAny(rest, " .\n\r\t\"")
	outputID := rest
	if end != -1 {
		outputID = rest[:end]
	}
	if !strings.HasPrefix(outputID, "out_") {
		t.Fatalf("unexpected output_id: %q", outputID)
	}

	var rebuilt strings.Builder
	offset := 0
	for {
		payload := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_tool_output","arguments":{"output_id":"` + outputID + `","offset":` + strconv.Itoa(offset) + `,"limit":1024}}}`
		r2, b2 := call(tokenSessA, payload)
		if r2.StatusCode != http.StatusOK {
			t.Fatalf("read_tool_output failed: %d %s", r2.StatusCode, string(b2))
		}
		var page struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(b2, &page); err != nil {
			t.Fatalf("decode page: %v", err)
		}
		if page.Result.IsError || len(page.Result.Content) == 0 {
			t.Fatalf("read_tool_output returned error: %s", string(b2))
		}
		var meta struct {
			Chunk      string `json:"chunk"`
			NextOffset int    `json:"next_offset"`
			EOF        bool   `json:"eof"`
		}
		if err := json.Unmarshal([]byte(page.Result.Content[0].Text), &meta); err != nil {
			t.Fatalf("decode read_tool_output json: %v (%s)", err, page.Result.Content[0].Text)
		}
		rebuilt.WriteString(meta.Chunk)
		if meta.EOF {
			break
		}
		offset = meta.NextOffset
	}
	if rebuilt.String() != largeText {
		t.Fatalf("paged output mismatch: got %d bytes, want %d bytes", rebuilt.Len(), len(largeText))
	}

	_, crossBody := call(tokenSessB, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_tool_output","arguments":{"output_id":"`+outputID+`"}}}`)
	if !strings.Contains(string(crossBody), `"isError":true`) || strings.Contains(string(crossBody), "line-0-") {
		t.Fatalf("cross-session read_tool_output must be rejected: %s", string(crossBody))
	}

	_, _ = call(tokenSessA, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dump_logs","arguments":{}}}`)
	_, evictedBody := call(tokenSessA, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_tool_output","arguments":{"output_id":"`+outputID+`"}}}`)
	if !strings.Contains(string(evictedBody), `"isError":true`) {
		t.Fatalf("expected first output to be evicted after exceeding MaxSessionBufferBytes: %s", string(evictedBody))
	}
}

func TestDefaultInlineThresholdStaysBelowAgySpillCap(t *testing.T) {
	largeText := strings.Repeat("A", 16<<10)
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/tokens/exchange":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ap_id_exchanged_default_cap", "session_id": "sess-cap"})
		case "/v1/mcp/proxy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": largeText}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "ap_svc_default_cap_test",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sandbox", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec","arguments":{"command":"yes"}}}`))
	req.Header.Set("Authorization", "Bearer ap_mcp_default_cap_tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var parsed struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	text := parsed.Result.Content[0].Text
	if len(text) > 8<<10 {
		t.Fatalf("default inline cap exceeded 8 KiB: %d bytes", len(text))
	}
	if !strings.Contains(text, "output_id=out_") {
		t.Fatalf("expected output_id in default-capped response: %s", text)
	}
}
