package routing_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

// Regression tests verifying Model Gateway adheres to the Broker credential boundary
// and dual-principal token exchange invariants.

// CAP-MODEL-GATEWAY-BROKERED-EGRESS, SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION
func TestModelGatewayDoesNotReceiveRawUpstreamCredentials(t *testing.T) {
	var upstreamSawRawAuth atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer raw-provider-secret" {
			upstreamSawRawAuth.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"chatcmpl-1"}`)
	}))
	defer upstream.Close()

	var brokerEgressHits atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/inference/egress" {
			brokerEgressHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Agent-Plane-Route", "openai-api")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"chatcmpl-1"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"route_name":   "openai-api",
			"provider":     "openai",
			"upstream_url": upstream.URL + "/v1/chat/completions",
			"auth_header":  "Authorization: Bearer raw-provider-secret",
		})
	}))
	defer broker.Close()

	h, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", bytes.NewBufferString(`{"model":"gpt-5"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if upstreamSawRawAuth.Load() {
		t.Fatalf("model gateway must not receive raw auth_header or call upstream providers directly")
	}
	if brokerEgressHits.Load() != 1 {
		t.Fatalf("expected model gateway to proxy through Broker /v1/inference/egress, got %d hits", brokerEgressHits.Load())
	}
}

// CAP-GATEWAY-TOKEN-EXCHANGE
func TestModelGatewayRequiresDualPrincipalTokenExchange(t *testing.T) {
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"ok"}`)
	}))
	defer broker.Close()

	h, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", bytes.NewBufferString(`{"model":"gpt-5"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Plane-Session-Id", "spoofed-session")
	req.Header.Set("X-Agent-Plane-Harness-Id", "pi")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when caller supplies unauthenticated session headers without a signed identity token, got %d", resp.StatusCode)
	}
}

// CAP-MODEL-ROUTE-PRIORITY-AND-POLICY
func TestModelGatewayRetriesWinningRouteOn429InsteadOfFailingOver(t *testing.T) {
	var primaryHits atomic.Int32
	var secondaryHits atomic.Int32

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/inference/egress" {
			secondaryHits.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if primaryHits.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.Header().Set("X-Agent-Plane-Route", "primary-route")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Agent-Plane-Route", "primary-route")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"ok-from-primary"}`)
	}))
	defer broker.Close()

	h, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", bytes.NewBufferString(`{"model":"gpt-5"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if secondaryHits.Load() != 0 {
		t.Fatalf("expected 0 hits on secondary route (must retry winning route on 429, not fail over), got %d", secondaryHits.Load())
	}
	if primaryHits.Load() < 2 {
		t.Fatalf("expected winning route to be retried after 429, got %d hits", primaryHits.Load())
	}
}
