package mcp_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/mcp"
)

// Regression tests verifying MCP Gateway adheres to the Broker credential boundary
// and dual-principal token exchange invariants.

// CAP-MCP-GATEWAY-ENFORCEMENT, SEC-P01-CREDENTIALS-IN-BROKER, SEC-P03-BROKERED-INJECTION
func TestMcpGatewayDoesNotCallUpstreamDirectlyWithRawCredentials(t *testing.T) {
	var directUpstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directUpstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"upstream_url":  upstream.URL,
			"authorization": "Bearer raw-upstream-secret-should-never-reach-gateway",
			"allowed_tools": []string{"list_*"},
		})
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "static-gateway-token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","arguments":{}}}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer ap_mcp_test_token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if directUpstreamHits.Load() > 0 {
		t.Fatalf("MCP gateway must not call upstream MCP servers directly with raw credentials")
	}
}

// CAP-GATEWAY-TOKEN-EXCHANGE
func TestMcpGatewayUsesDualPrincipalTokenExchangeInsteadOfStaticGatewayToken(t *testing.T) {
	var sawStaticToken atomic.Bool
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer static-gateway-token" {
			sawStaticToken.Store(true)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer broker.Close()

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   broker.URL,
		BrokerToken: "static-gateway-token",
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	req, err := http.NewRequest(http.MethodPost, gw.URL+"/mcp/sentry", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer ap_mcp_test_token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if sawStaticToken.Load() {
		t.Fatalf("MCP gateway must present a dual-principal exchanged token to Broker, not a static gateway_token")
	}
}
