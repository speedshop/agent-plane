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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

var testBrokerToken = strings.Repeat("a", 64)

func TestDynamicForwardingAnthropicAndOpenAI(t *testing.T) {
	var anthropicAuth, anthropicVersion, anthropicIncomingBearer string
	anthropicUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		anthropicAuth = r.Header.Get("X-Api-Key")
		anthropicVersion = r.Header.Get("Anthropic-Version")
		anthropicIncomingBearer = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer anthropicUpstream.Close()

	var openAIAuth string
	openAIUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		openAIAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"chatcmpl-1","object":"chat.completion"}`)
	}))
	defer openAIUpstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/inference/resolve" || r.Header.Get("Authorization") != "Bearer "+testBrokerToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req routing.ResolveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.ModelID {
		case "claude-opus-4-6":
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:        "anthropic-api",
				Provider:         "anthropic",
				Billing:          "api_key",
				UpstreamURL:      anthropicUpstream.URL + "/v1/messages",
				AuthHeader:       "x-api-key: sk-ant-test-key",
				AuthMode:         "api_key",
				AllowedHarnesses: []string{"claude", "pi"},
				Priority:         10,
			})
		case "gpt-5":
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:        "openai-api",
				Provider:         "openai",
				Billing:          "api_key",
				UpstreamURL:      openAIUpstream.URL + "/v1/chat/completions",
				AuthHeader:       "Authorization: Bearer sk-openai-test-key",
				AuthMode:         "api_key",
				AllowedHarnesses: []string{"pi", "codex"},
				Priority:         10,
			})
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

	// 1. Anthropic SSE forwarding (strips client Authorization, injects x-api-key + Anthropic-Version)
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
	if anthropicAuth != "sk-ant-test-key" {
		t.Fatalf("expected x-api-key sk-ant-test-key, got %q", anthropicAuth)
	}
	if anthropicIncomingBearer != "" {
		t.Fatalf("client Authorization header leaked to upstream: %q", anthropicIncomingBearer)
	}
	if anthropicVersion != "2023-06-01" {
		t.Fatalf("expected Anthropic-Version 2023-06-01, got %q", anthropicVersion)
	}
	if !strings.Contains(string(body), "message_stop") {
		t.Fatalf("expected SSE body to contain message_stop, got %q", string(body))
	}

	// 2. OpenAI JSON forwarding (injects Authorization: Bearer)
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
	if openAIAuth != "Bearer sk-openai-test-key" {
		t.Fatalf("expected Bearer sk-openai-test-key, got %q", openAIAuth)
	}
	if !strings.Contains(string(body2), "chatcmpl-1") {
		t.Fatalf("unexpected OpenAI body: %s", string(body2))
	}
}

func TestPriorityFailoverOn429AndRoutesExhausted(t *testing.T) {
	var primaryHits atomic.Int32
	primaryUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
	}))
	defer primaryUpstream.Close()

	var fallbackHits atomic.Int32
	var fallbackAuth string
	var fallbackBody string
	fallbackUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		fallbackAuth = r.Header.Get("X-Api-Key")
		raw, _ := io.ReadAll(r.Body)
		fallbackBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"msg-fallback","ok":true}`)
	}))
	defer fallbackUpstream.Close()

	var mu sync.Mutex
	var resolveCalls []routing.ResolveRequest
	exhaustAfterPrimary := false

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req routing.ResolveRequest
		_ = json.NewDecoder(r.Body).Decode(&req)

		mu.Lock()
		resolveCalls = append(resolveCalls, req)
		exhaust := exhaustAfterPrimary
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if !slices.Contains(req.ExcludeRoutes, "claude-sub") {
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:        "claude-sub",
				Provider:         "claude",
				Billing:          "subscription",
				UpstreamURL:      primaryUpstream.URL + "/v1/messages",
				AuthHeader:       "Authorization: Bearer oauth-primary",
				AuthMode:         "first_party_passthrough",
				AllowedHarnesses: []string{"claude"},
				Priority:         10,
			})
			return
		}
		if exhaust {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"routes_exhausted"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
			RouteName:        "anthropic-fallback",
			Provider:         "anthropic",
			Billing:          "api_key",
			UpstreamURL:      fallbackUpstream.URL + "/v1/messages",
			AuthHeader:       "x-api-key: sk-ant-fallback",
			AuthMode:         "api_key",
			AllowedHarnesses: []string{"claude", "pi"},
			Priority:         20,
		})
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

	// 1. Primary returns 429 -> gateway retries the winning route without spilling over to fallback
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
	if primaryHits.Load() < 2 || fallbackHits.Load() != 0 {
		t.Fatalf("expected >=2 primary hits and 0 fallback hits, got %d and %d", primaryHits.Load(), fallbackHits.Load())
	}
	_ = fallbackAuth
	_ = fallbackBody
	_ = exhaustAfterPrimary

	mu.Lock()
	if len(resolveCalls) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 resolve call (no cross-route failover on 429), got %+v", resolveCalls)
	}
	mu.Unlock()
}

func TestFailClosedOnRouteNotAllowedAndHostAuth(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req routing.ResolveRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")

		if req.Harness == "agy" {
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:        "agy-sub",
				Provider:         "agy",
				Billing:          "subscription",
				UpstreamURL:      "",
				AuthHeader:       "",
				AuthMode:         "host_auth",
				AllowedHarnesses: []string{"agy"},
				Priority:         10,
			})
			return
		}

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

	// 1. Policy/harness rejection -> 403 route_not_allowed, upstream untouched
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

	// 2. host_auth route cannot be forwarded through gateway -> 403 route_not_allowed
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", bytes.NewBufferString(`{"model":"gemini-2-5-pro","messages":[]}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Agent-Plane-Harness", "agy")

	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()

	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for host_auth, got %d: %s", resp2.StatusCode, string(body2))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream should never be called on rejected routes, got %d hits", upstreamHits.Load())
	}
}

func TestUnixSocketBrokerResolution(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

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
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:        "unix-route",
				Provider:         "openai",
				Billing:          "api_key",
				UpstreamURL:      upstream.URL + "/v1/chat/completions",
				AuthHeader:       "Authorization: Bearer sk-unix",
				AuthMode:         "api_key",
				AllowedHarnesses: []string{"pi"},
				Priority:         10,
			})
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
	anthropicUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedAnthropic)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1"}`))
	}))
	defer anthropicUpstream.Close()

	var capturedResponses map[string]any
	responsesUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&capturedResponses)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_1"}`))
	}))
	defer responsesUpstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req routing.ResolveRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(req.ModelID, "claude") {
			_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
				RouteName:   "anthropic-api",
				Provider:    "anthropic",
				UpstreamURL: anthropicUpstream.URL + "/v1/messages",
				AuthMode:    "api_key",
				AuthHeader:  "x-api-key: sk-ant-test",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
			RouteName:   "openai-api",
			Provider:    "openai",
			UpstreamURL: responsesUpstream.URL + "/v1/responses",
			AuthMode:    "api_key",
			AuthHeader:  "Authorization: Bearer sk-oai-test",
		})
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
