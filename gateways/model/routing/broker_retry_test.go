package routing_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

func TestBrokerRetryRecoversFrom502And503WithBodyReplay(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"chatcmpl-retry-ok"}`)
	}))
	defer upstream.Close()

	var mu sync.Mutex
	var seenBodies []string
	var attempts atomic.Int32

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenBodies = append(seenBodies, string(raw))
		mu.Unlock()

		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "restarting")
			return
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "still restarting")
			return
		case 3:
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = io.WriteString(w, "timeout")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(routing.ResolvedRoute{
			RouteName:        "openai-api",
			Provider:         "openai",
			Billing:          "api_key",
			UpstreamURL:      upstream.URL + "/v1/chat/completions",
			AuthHeader:       "Authorization: Bearer sk-retry-test",
			AuthMode:         "api_key",
			AllowedHarnesses: []string{"pi"},
			Priority:         10,
		})
	}))
	defer broker.Close()

	t.Setenv("GATEWAY_BROKER_RETRY_WINDOW_MS", "5000")

	handler, err := routing.NewHandler(routing.Config{
		BrokerURL:   broker.URL,
		BrokerToken: testBrokerToken,
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
	gw := httptest.NewServer(handler)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/v1/route/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Plane-Harness", "pi")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("gateway request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after broker retries, got %d: %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "chatcmpl-retry-ok") {
		t.Fatalf("unexpected response body: %s", string(body))
	}
	if attempts.Load() != 4 {
		t.Fatalf("expected 4 broker attempts (502, 503, 504, 200), got %d", attempts.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenBodies) != 4 {
		t.Fatalf("expected 4 recorded bodies, got %d", len(seenBodies))
	}
	for i := 1; i < len(seenBodies); i++ {
		if seenBodies[i] != seenBodies[0] {
			t.Fatalf("request body mismatch on retry %d: got %q, want %q", i, seenBodies[i], seenBodies[0])
		}
	}
}

func TestPostBrokerWithRetryRecoversFromConnectionRefused(t *testing.T) {
	// Reserve an ephemeral port, then close it so the initial attempt receives ECONNREFUSED.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	var receivedBody string
	var receivedHeader string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			receivedBody = string(raw)
			receivedHeader = r.Header.Get("X-Agent-Plane-Ticket")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"recovered":true}`)
		}),
	}

	serverStarted := make(chan net.Listener, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		rebound, bindErr := net.Listen("tcp4", addr)
		if bindErr != nil {
			close(serverStarted)
			return
		}
		serverStarted <- rebound
		_ = srv.Serve(rebound)
	}()
	defer func() {
		_ = srv.Close()
		if rebound, ok := <-serverStarted; ok && rebound != nil {
			_ = rebound.Close()
		}
	}()

	payload := []byte(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"ping"}]}`)
	resp, err := routing.PostBrokerWithRetry(
		context.Background(),
		http.DefaultClient,
		"http://"+addr+"/v1/inference/chat/completions",
		payload,
		testBrokerToken,
		map[string]string{"X-Agent-Plane-Ticket": "ticket-123"},
		5*time.Second,
		2*time.Second,
	)
	if err != nil {
		t.Fatalf("expected recovery from connection refused, got error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after recovery, got %d: %s", resp.StatusCode, string(body))
	}
	if receivedBody != string(payload) {
		t.Fatalf("replayed body mismatch: got %q, want %q", receivedBody, string(payload))
	}
	if receivedHeader != "ticket-123" {
		t.Fatalf("expected ticket header preserved, got %q", receivedHeader)
	}
}

func TestPostBrokerWithRetryDoesNotRetryNonTransientStatusesOrCancelledContext(t *testing.T) {
	var hits atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/403":
			w.WriteHeader(http.StatusForbidden)
		case "/429":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer broker.Close()

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/403", http.StatusForbidden},
		{"/429", http.StatusTooManyRequests},
		{"/500", http.StatusInternalServerError},
	} {
		hits.Store(0)
		resp, err := routing.PostBrokerWithRetry(
			context.Background(),
			http.DefaultClient,
			broker.URL+tc.path,
			[]byte(`{}`),
			testBrokerToken,
			nil,
			2*time.Second,
			time.Second,
		)
		if err != nil {
			t.Fatalf("%s returned unexpected error: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: expected status %d, got %d", tc.path, tc.status, resp.StatusCode)
		}
		if hits.Load() != 1 {
			t.Fatalf("%s: expected 1 attempt without retry, got %d", tc.path, hits.Load())
		}
	}

	// Context cancellation aborts retries promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	hits.Store(0)
	resp, err := routing.PostBrokerWithRetry(
		ctx,
		http.DefaultClient,
		broker.URL+"/503",
		[]byte(`{}`),
		testBrokerToken,
		nil,
		10*time.Second,
		time.Second,
	)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatalf("expected context deadline error on cancelled retry loop")
	}
	if hits.Load() > 2 {
		t.Fatalf("expected retry loop to stop on context cancellation, got %d attempts", hits.Load())
	}
}
