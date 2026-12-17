package egress_test

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/egress"
)

// Regression tests verifying Egress Gateway proxies through Access Broker without
// receiving or injecting raw upstream secrets.

// CAP-SANDBOX-STAND-INS, SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION
func TestEgressGatewayDoesNotReceiveRawUpstreamSecretsFromBroker(t *testing.T) {
	var upstreamSawRawSecretFromGateway atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer raw-upstream-secret" {
			upstreamSawRawSecretFromGateway.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"authorization": "Bearer raw-upstream-secret",
		})
	}))
	defer broker.Close()

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "broker-egress-test-token",
		UpstreamURL: upstream.URL,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	req, err := http.NewRequest(http.MethodGet, proxy.URL+"/repos/acme/web-app", strings.NewReader(""))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer ap_si_test_stand_in")
	req.Header.Set("X-Agent-Plane-Sandbox-Attestation", "test-attestation")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if upstreamSawRawSecretFromGateway.Load() {
		t.Fatalf("egress gateway must not receive or inject raw upstream credentials; credential injection belongs in Broker")
	}
}
