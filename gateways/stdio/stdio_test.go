package stdio_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/speedshop/agent-plane/gateways/stdio"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__stdio_helper__" {
		os.Exit(runStdioHelper())
	}
	os.Exit(m.Run())
}

func runStdioHelper() int {
	reader := bufio.NewReader(os.Stdin)
	pid := os.Getpid()
	apiKey := os.Getenv("HEROKU_API_KEY")
	team := os.Getenv("HEROKU_TEAM")
	leaked := os.Getenv("PARENT_SECRET_SHOULD_NOT_LEAK")
	initialized := false

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				return 0
			}
			return 1
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
			continue
		}

		switch req.Method {
		case "initialize":
			writeHelperResp(req.ID, map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake-heroku-stdio", "version": "1.0.0"},
			})
		case "notifications/initialized":
			initialized = true
		case "tools/list":
			writeHelperResp(req.ID, map[string]any{
				"tools": []map[string]any{
					{
						"name":        "whoami",
						"description": "Return process identity and configured env",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
					{
						"name":        "crash_now",
						"description": "Exit immediately without responding",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
					{
						"name":        "exit_after_reply",
						"description": "Reply and then exit",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
				},
			})
		case "tools/call":
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			switch params.Name {
			case "crash_now":
				return 42
			case "exit_after_reply":
				payload, _ := json.Marshal(map[string]any{"pid": pid, "key": apiKey})
				writeHelperResp(req.ID, map[string]any{
					"isError": false,
					"content": []map[string]any{{"type": "text", "text": string(payload)}},
				})
				return 0
			case "whoami":
				payload, _ := json.Marshal(map[string]any{
					"pid":         pid,
					"api_key":     apiKey,
					"team":        team,
					"leaked":      leaked,
					"initialized": initialized,
				})
				writeHelperResp(req.ID, map[string]any{
					"isError": false,
					"content": []map[string]any{{"type": "text", "text": string(payload)}},
				})
			default:
				writeHelperErr(req.ID, -32602, "unknown tool")
			}
		default:
			if len(req.ID) > 0 {
				writeHelperErr(req.ID, -32601, "method not found")
			}
		}
	}
}

func writeHelperResp(id json.RawMessage, result any) {
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
	_, _ = fmt.Fprintln(os.Stdout, string(out))
}

func writeHelperErr(id json.RawMessage, code int, msg string) {
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	})
	_, _ = fmt.Fprintln(os.Stdout, string(out))
}

func TestStdioAdapterLifecycleIsolationAndRecovery(t *testing.T) {
	t.Setenv("PARENT_SECRET_SHOULD_NOT_LEAK", "top-secret-parent-value")

	h, err := stdio.NewHandler(stdio.Config{
		Servers: map[string]stdio.ServerConfig{
			"heroku": {
				Command: os.Args[0],
				Args:    []string{"__stdio_helper__"},
				EnvHeaders: map[string]string{
					"HEROKU_API_KEY": "X-Mcp-Env-Heroku-Api-Key",
				},
				OptionalEnvHeaders: map[string]string{
					"HEROKU_TEAM": "X-Mcp-Env-Heroku-Team",
				},
				TimeoutSeconds: 10,
			},
		},
		IdleTTL:      2 * time.Minute,
		MaxProcesses: 8,
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
	defer h.Close()

	srv := httptest.NewServer(h)
	defer srv.Close()

	healthResp, err := srv.Client().Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var healthBody map[string]any
	if err := json.NewDecoder(healthResp.Body).Decode(&healthBody); err != nil {
		t.Fatal(err)
	}
	healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK || healthBody["status"] != "ok" {
		t.Fatalf("unexpected /health: status=%d body=%v", healthResp.StatusCode, healthBody)
	}

	notFoundResp, err := srv.Client().Post(srv.URL+"/mcp/unknown", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown slug, got %d", notFoundResp.StatusCode)
	}

	methodResp, err := srv.Client().Get(srv.URL + "/mcp/heroku")
	if err != nil {
		t.Fatal(err)
	}
	methodResp.Body.Close()
	if methodResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /mcp/heroku, got %d", methodResp.StatusCode)
	}

	oversized := bytes.Repeat([]byte("a"), (4<<20)+64)
	largeResp, err := srv.Client().Post(srv.URL+"/mcp/heroku", "application/json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	largeResp.Body.Close()
	if largeResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", largeResp.StatusCode)
	}

	unauthReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/heroku", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthResp, err := srv.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when required env header missing, got %d", unauthResp.StatusCode)
	}

	clientA := map[string]string{
		"X-Mcp-Env-Heroku-Api-Key": "key-alpha",
		"X-Mcp-Env-Heroku-Team":    "team-a",
	}
	clientB := map[string]string{
		"X-Mcp-Env-Heroku-Api-Key": "key-beta",
	}

	initResp := postRPC(t, srv.Client(), srv.URL+"/mcp/heroku", clientA, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
	})
	if initResp["result"] == nil {
		t.Fatalf("expected initialize result, got %v", initResp)
	}

	listResp := postRPC(t, srv.Client(), srv.URL+"/mcp/heroku", clientA, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("expected 3 tools, got %d", len(tools))
	}

	whoA1 := callWhoami(t, srv.Client(), srv.URL+"/mcp/heroku", clientA)
	whoA2 := callWhoami(t, srv.Client(), srv.URL+"/mcp/heroku", clientA)
	whoB := callWhoami(t, srv.Client(), srv.URL+"/mcp/heroku", clientB)

	if whoA1["initialized"] != true {
		t.Fatalf("expected child stdio handshake completed, got %v", whoA1)
	}
	if whoA1["leaked"] != "" {
		t.Fatalf("parent environment leaked into child: %q", whoA1["leaked"])
	}
	if whoA1["api_key"] != "key-alpha" || whoA1["team"] != "team-a" {
		t.Fatalf("unexpected clientA env: %v", whoA1)
	}
	if whoB["api_key"] != "key-beta" || whoB["team"] != "" {
		t.Fatalf("unexpected clientB env: %v", whoB)
	}
	if whoA1["pid"] != whoA2["pid"] {
		t.Fatalf("expected warm process reuse for identical credentials: pid1=%v pid2=%v", whoA1["pid"], whoA2["pid"])
	}
	if whoA1["pid"] == whoB["pid"] {
		t.Fatalf("different credentials shared child process pid=%v", whoA1["pid"])
	}

	crashResp := postRPC(t, srv.Client(), srv.URL+"/mcp/heroku", clientA, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params":  map[string]any{"name": "crash_now"},
	})
	if crashResp["error"] == nil {
		t.Fatalf("expected error on crash_now, got %v", crashResp)
	}

	whoA3 := callWhoami(t, srv.Client(), srv.URL+"/mcp/heroku", clientA)
	if whoA3["pid"] == whoA1["pid"] {
		t.Fatalf("expected fresh child pid after crash, still got %v", whoA3["pid"])
	}

	postRPC(t, srv.Client(), srv.URL+"/mcp/heroku", clientB, map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params":  map[string]any{"name": "exit_after_reply"},
	})
	time.Sleep(50 * time.Millisecond)

	whoB2 := callWhoami(t, srv.Client(), srv.URL+"/mcp/heroku", clientB)
	if whoB2["pid"] == whoB["pid"] {
		t.Fatalf("expected restarted child pid after exit_after_reply, still got %v", whoB2["pid"])
	}
}

func callWhoami(t *testing.T, client *http.Client, endpoint string, hdrs map[string]string) map[string]any {
	t.Helper()
	resp := postRPC(t, client, endpoint, hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "whoami"},
	})
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("expected result map, got %v", resp)
	}
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("failed to decode whoami payload %q: %v", text, err)
	}
	return decoded
}

func postRPC(t *testing.T, client *http.Client, endpoint string, hdrs map[string]string, payload map[string]any) map[string]any {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
