package routing_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

var testBrokerToken = strings.Repeat("a", 64)

func TestBrokerProxiedForwardingAnthropicAndOpenAI(t *testing.T) {
	var seenAnthropicBearer, seenAnthropicPath, seenOpenAIPath string
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/inference/egress" || r.Header.Get("Authorization") != "Bearer "+testBrokerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		modelID := r.Header.Get("X-Agent-Plane-Model")
		switch modelID {
		case "claude-opus-4-6":
			seenAnthropicBearer = r.Header.Get("Authorization")
			seenAnthropicPath = r.Header.Get("X-Agent-Plane-Route-Path")
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Agent-Plane-Route", "anthropic-api")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
			_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		case "gpt-5":
			seenOpenAIPath = r.Header.Get("X-Agent-Plane-Route-Path")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Agent-Plane-Route", "openai-api")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"chatcmpl-1","object":"chat.completion"}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"route_not_allowed"}`)
		}
	}))
	defer broker.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	// 1. Anthropic SSE forwarding through Broker /v1/inference/egress (never leaks client Authorization)
	req, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/messages", strings.NewReader(`{"model":"claude-opus-4-6","stream":true,"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-secret-must-not-leak")
	req.Header.Set("X-Agent-Plane-Harness", "claude")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request to gateway failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Agent-Plane-Route") != "anthropic-api" {
		t.Fatalf("expected route anthropic-api, got %q", resp.Header.Get("X-Agent-Plane-Route"))
	}
	if seenAnthropicBearer != "Bearer "+testBrokerToken {
		t.Fatalf("client Authorization leaked or broker token missing: %q", seenAnthropicBearer)
	}
	if seenAnthropicPath != "messages" {
		t.Fatalf("expected route path messages, got %q", seenAnthropicPath)
	}
	if !strings.Contains(string(body), "message_stop") {
		t.Fatalf("expected SSE body to contain message_stop, got %q", string(body))
	}

	// 2. OpenAI JSON forwarding through Broker /v1/inference/egress
	req2, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Agent-Plane-Harness", "codex")

	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("request to gateway failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp2.StatusCode, string(body2))
	}
	if resp2.Header.Get("X-Agent-Plane-Route") != "openai-api" {
		t.Fatalf("expected route openai-api, got %q", resp2.Header.Get("X-Agent-Plane-Route"))
	}
	if seenOpenAIPath != "chat/completions" {
		t.Fatalf("expected route path chat/completions, got %q", seenOpenAIPath)
	}
	if !strings.Contains(string(body2), "chatcmpl-1") {
		t.Fatalf("unexpected OpenAI body: %s", string(body2))
	}
}

func TestDualPrincipalTokenExchangeOnModelGateway(t *testing.T) {
	const (
		serviceToken   = "ap_svc_model_gateway_service_token_0123456789"
		sessionToken   = "ap_id_session_model_token_0123456789abcdef"
		exchangedToken = "ap_id_dual_principal_model_broker_token_999"
	)

	var exchangeCalled atomic.Bool
	var egressAuth string

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tokens/exchange":
			exchangeCalled.Store(true)
			if r.Header.Get("Authorization") != "Bearer "+serviceToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["session_token"] != sessionToken || body["target_audience"] != "broker" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": exchangedToken})
		case "/v1/inference/egress":
			egressAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Agent-Plane-Route", "openai-api")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"chatcmpl-dual"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer broker.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: serviceToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	// Without caller ap_id_ token, service-identity gateway refuses 401
	reqNoAuth, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[]}`))
	reqNoAuth.Header.Set("Content-Type", "application/json")
	respNoAuth, err := http.DefaultClient.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without caller identity token, got %d", respNoAuth.StatusCode)
	}

	// With caller ap_id_ token, gateway exchanges for dual-principal token and forwards to /v1/inference/egress
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with dual-principal exchange, got %d: %s", resp.StatusCode, string(body))
	}
	if !exchangeCalled.Load() {
		t.Fatalf("expected /v1/tokens/exchange to be called")
	}
	if egressAuth != "Bearer "+exchangedToken {
		t.Fatalf("expected /v1/inference/egress to receive exchanged token, got %q", egressAuth)
	}
}

func TestRetriesWinningRouteOn429WithoutFailingOver(t *testing.T) {
	var primaryHits atomic.Int32

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/inference/egress" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		primaryHits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.Header().Set("X-Agent-Plane-Route", "claude-sub")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
	}))
	defer broker.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	payload := `{"model":"claude-opus-4-6","messages":[{"role":"user","content":"hello"}]}`
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/messages", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Plane-Harness", "claude")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exhausting retries on winning route, got %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Agent-Plane-Route") != "claude-sub" {
		t.Fatalf("expected winning route claude-sub, got %q", resp.Header.Get("X-Agent-Plane-Route"))
	}
	if primaryHits.Load() != 3 {
		t.Fatalf("expected 3 attempts (initial + 2 retries), got %d", primaryHits.Load())
	}
}

func TestFailClosedOnRouteNotAllowedAndHostAuth(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"route_not_allowed"}`)
	}))
	defer broker.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", bytes.NewBufferString(`{"model":"claude-opus-4-6","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Plane-Harness", "pi")
	req.Header.Set("X-Agent-Plane-Inference-Policy", "zero_data_retention")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), `"route_not_allowed"`) {
		t.Fatalf("expected route_not_allowed error, got %s", string(body))
	}
}

func TestUnixSocketBrokerEgress(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "ap-gw-*")
	if err != nil {
		t.Fatalf("mkdirtemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "b.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("unix listen failed: %v", err)
	}
	defer ln.Close()

	brokerSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/inference/egress" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Agent-Plane-Route", "unix-route")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		}),
	}
	go func() { _ = brokerSrv.Serve(ln) }()
	defer brokerSrv.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerSocket: sockPath,
		BrokerToken:  testBrokerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Plane-Harness", "pi")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Agent-Plane-Route") != "unix-route" {
		t.Fatalf("expected 200 via unix-route, got status=%d route=%q", resp.StatusCode, resp.Header.Get("X-Agent-Plane-Route"))
	}
}

func TestThinkingDisplayAndReasoningSummaryInjection(t *testing.T) {
	var capturedAnthropic map[string]any
	var capturedResponses map[string]any

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/inference/egress" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Agent-Plane-Route-Path") == "messages" {
			_ = json.NewDecoder(r.Body).Decode(&capturedAnthropic)
			w.Header().Set("X-Agent-Plane-Route", "anthropic-api")
			_, _ = w.Write([]byte(`{"id":"msg_1"}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&capturedResponses)
		w.Header().Set("X-Agent-Plane-Route", "openai-api")
		_, _ = w.Write([]byte(`{"id":"resp_1"}`))
	}))
	defer broker.Close()

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	// 1. Anthropic /v1/route/messages with adaptive thinking -> injects display: "summarized"
	req1, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/messages", strings.NewReader(`{"model":"claude-opus-5-5","stream":true,"thinking":{"type":"adaptive"},"messages":[]}`))
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	thinking, _ := capturedAnthropic["thinking"].(map[string]any)
	if thinking["display"] != "summarized" {
		t.Fatalf("expected thinking.display=summarized, got %#v", capturedAnthropic["thinking"])
	}

	// 2. OpenAI /v1/route/responses with reasoning effort -> injects summary: "detailed"
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/responses", strings.NewReader(`{"model":"gpt-6.3-astra","stream":true,"reasoning":{"effort":"high"},"input":"hi"}`))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	reasoning, _ := capturedResponses["reasoning"].(map[string]any)
	if reasoning["summary"] != "detailed" {
		t.Fatalf("expected reasoning.summary=detailed, got %#v", capturedResponses["reasoning"])
	}

	// 3. Anthropic with explicit display="omitted" (Claude Code CLI default) -> upgraded to "summarized"
	capturedAnthropic = nil
	req3, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/messages", strings.NewReader(`{"model":"claude-sonnet-5-5","stream":true,"thinking":{"type":"adaptive","display":"omitted"},"messages":[]}`))
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	thinking3, _ := capturedAnthropic["thinking"].(map[string]any)
	if thinking3["display"] != "summarized" {
		t.Fatalf("expected thinking.display=omitted to be upgraded to summarized, got %#v", capturedAnthropic["thinking"])
	}

	// 4. OpenAI Responses with summary="auto" -> upgraded to "detailed"
	capturedResponses = nil
	req4, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/responses", strings.NewReader(`{"model":"gpt-6.3-astra","stream":true,"reasoning":{"effort":"medium","summary":"auto"},"input":"hi"}`))
	req4.Header.Set("Content-Type", "application/json")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp4.Body.Close()
	reasoning4, _ := capturedResponses["reasoning"].(map[string]any)
	if reasoning4["summary"] != "detailed" {
		t.Fatalf("expected reasoning.summary=auto to be upgraded to detailed, got %#v", capturedResponses["reasoning"])
	}

	// 5. Anthropic with explicit display="updates" (Claude Code 2.1.334+ default for sonnet-5-5) -> upgraded to "summarized"
	capturedAnthropic = nil
	req5, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/messages", strings.NewReader(`{"model":"claude-sonnet-5-5","stream":true,"thinking":{"type":"adaptive","display":"updates"},"messages":[]}`))
	req5.Header.Set("Content-Type", "application/json")
	resp5, err := http.DefaultClient.Do(req5)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp5.Body.Close()
	thinking5, _ := capturedAnthropic["thinking"].(map[string]any)
	if thinking5["display"] != "summarized" {
		t.Fatalf("expected thinking.display=updates to be upgraded to summarized, got %#v", capturedAnthropic["thinking"])
	}

	// 6. OpenAI Responses with summary="concise" -> upgraded to "detailed"
	capturedResponses = nil
	req6, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/responses", strings.NewReader(`{"model":"gpt-6.3-astra","stream":true,"reasoning":{"effort":"medium","summary":"concise"},"input":"hi"}`))
	req6.Header.Set("Content-Type", "application/json")
	resp6, err := http.DefaultClient.Do(req6)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp6.Body.Close()
	reasoning6, _ := capturedResponses["reasoning"].(map[string]any)
	if reasoning6["summary"] != "detailed" {
		t.Fatalf("expected reasoning.summary=concise to be upgraded to detailed, got %#v", capturedResponses["reasoning"])
	}
}
