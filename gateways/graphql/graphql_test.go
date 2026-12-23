package graphql_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/speedshop/agent-plane/gateways/graphql"
)

const testIntrospectionJSON = `{
  "data": {
    "__schema": {
      "queryType": { "name": "Query" },
      "mutationType": { "name": "Mutation" },
      "types": [
        {
          "kind": "OBJECT",
          "name": "Query",
          "fields": [
            {
              "name": "actor",
              "description": "Current New Relic actor",
              "args": [
                {
                  "name": "accountId",
                  "description": "Target account ID",
                  "defaultValue": null,
                  "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "SCALAR", "name": "Int", "ofType": null } }
                }
              ],
              "type": { "kind": "OBJECT", "name": "Actor", "ofType": null }
            },
            {
              "name": "serverVersion",
              "description": "Server version string",
              "args": [],
              "type": { "kind": "SCALAR", "name": "String", "ofType": null }
            }
          ]
        },
        {
          "kind": "OBJECT",
          "name": "Mutation",
          "fields": [
            {
              "name": "apiAccessCreateKeys",
              "description": "Create API keys",
              "args": [
                {
                  "name": "keys",
                  "description": "Key specs",
                  "defaultValue": null,
                  "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "INPUT_OBJECT", "name": "KeyInput", "ofType": null } }
                }
              ],
              "type": { "kind": "OBJECT", "name": "CreateKeysResult", "ofType": null }
            },
            {
              "name": "nerdStorageVaultWriteSecret",
              "description": "Write secret to NerdStorage vault",
              "args": [
                {
                  "name": "scope",
                  "description": "Vault scope",
                  "defaultValue": null,
                  "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "ENUM", "name": "VaultScope", "ofType": null } }
                }
              ],
              "type": { "kind": "OBJECT", "name": "VaultResult", "ofType": null }
            }
          ]
        },
        {
          "kind": "INPUT_OBJECT",
          "name": "KeyInput",
          "inputFields": [
            {
              "name": "name",
              "description": "Key name",
              "defaultValue": null,
              "type": { "kind": "NON_NULL", "name": null, "ofType": { "kind": "SCALAR", "name": "String", "ofType": null } }
            }
          ]
        },
        {
          "kind": "ENUM",
          "name": "VaultScope",
          "enumValues": [
            { "name": "ACCOUNT" },
            { "name": "ACTOR" }
          ]
        }
      ]
    }
  }
}`

func TestGraphQLAdapterIntrospectionExecutionAndSecurity(t *testing.T) {
	var introspectionHits atomic.Int32
	var execHits atomic.Int32
	var lastAPIKey, lastQuery, lastSkippedHdr string
	var lastVariables map[string]any

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		lastAPIKey = r.Header.Get("API-Key")
		lastSkippedHdr = r.Header.Get("X-Agent-Plane-Internal")
		w.Header().Set("Content-Type", "application/json")

		if strings.Contains(body.Query, "__schema") {
			introspectionHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(testIntrospectionJSON))
			return
		}

		execHits.Add(1)
		lastQuery = body.Query
		lastVariables = body.Variables

		if lastAPIKey == "trigger-gql-error" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"errors":[{"message":"unauthorized account"}]}`))
			return
		}
		if lastAPIKey == "trigger-http-500" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"actor":{"accounts":[{"id":123,"name":"Prod"}]}}}`))
	}))
	defer upstream.Close()

	h, err := graphql.NewHandler(graphql.Config{
		Endpoints: map[string]graphql.EndpointConfig{
			"newrelic": {
				URL:              upstream.URL,
				TimeoutSeconds:   10,
				SchemaTTLSeconds: 600,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}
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

	oversized := bytes.Repeat([]byte("x"), (4<<20)+64)
	largeResp, err := srv.Client().Post(srv.URL+"/mcp/newrelic", "application/json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	largeResp.Body.Close()
	if largeResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", largeResp.StatusCode)
	}

	hdrs := map[string]string{
		"API-Key":                "nr-key-1",
		"X-Agent-Plane-Internal": "must-not-forward",
	}

	listResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	names := make([]string, 0, len(tools))
	for _, rawTool := range tools {
		names = append(names, rawTool.(map[string]any)["name"].(string))
	}
	expected := []string{
		"mutation.apiAccessCreateKeys",
		"mutation.nerdStorageVaultWriteSecret",
		"query.actor",
		"query.serverVersion",
	}
	if strings.Join(names, ",") != strings.Join(expected, ",") {
		t.Fatalf("unexpected tool names: got %v want %v", names, expected)
	}
	if lastAPIKey != "nr-key-1" {
		t.Fatalf("expected forwarded API-Key, got %q", lastAPIKey)
	}
	if lastSkippedHdr != "" {
		t.Fatalf("expected X-Agent-Plane-* header stripped, got %q", lastSkippedHdr)
	}

	callResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "query.actor",
			"arguments": map[string]any{
				"accountId": 123,
				"select":    "accounts { id name }",
			},
		},
	})
	if callResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected non-error tool result, got %v", callResp)
	}
	if introspectionHits.Load() != 1 {
		t.Fatalf("expected cached introspection (1 hit), got %d", introspectionHits.Load())
	}
	expectedQuery := "query($accountId: Int!) { actor(accountId: $accountId) { accounts { id name } } }"
	if lastQuery != expectedQuery {
		t.Fatalf("unexpected GraphQL query:\ngot:  %s\nwant: %s", lastQuery, expectedQuery)
	}
	if lastVariables["accountId"] != float64(123) {
		t.Fatalf("unexpected GraphQL variables: %v", lastVariables)
	}

	defaultSelectResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "query.actor",
			"arguments": map[string]any{"accountId": 123},
		},
	})
	if defaultSelectResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected non-error default select result, got %v", defaultSelectResp)
	}
	if lastQuery != "query($accountId: Int!) { actor(accountId: $accountId) { __typename } }" {
		t.Fatalf("unexpected default select query: %s", lastQuery)
	}

	mutResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "mutation.apiAccessCreateKeys",
			"arguments": map[string]any{
				"keys":   map[string]any{"name": "ci-key"},
				"select": "createdKeys { id }",
			},
		},
	})
	if mutResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected non-error mutation result, got %v", mutResp)
	}
	if lastQuery != "mutation($keys: KeyInput!) { apiAccessCreateKeys(keys: $keys) { createdKeys { id } } }" {
		t.Fatalf("unexpected mutation query: %s", lastQuery)
	}

	hitsBeforeInjection := execHits.Load()
	injResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", hdrs, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "query.actor",
			"arguments": map[string]any{
				"accountId": 123,
				"select":    "id } mutation { evil",
			},
		},
	})
	if !injResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected injection select rejection, got %v", injResp)
	}
	if execHits.Load() != hitsBeforeInjection {
		t.Fatalf("rejected select must not reach upstream")
	}

	gqlErrResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", map[string]string{"API-Key": "trigger-gql-error"}, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "query.serverVersion",
			"arguments": map[string]any{},
		},
	})
	if !gqlErrResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected isError=true for GraphQL errors without data, got %v", gqlErrResp)
	}

	httpErrResp := postRPC(t, srv.Client(), srv.URL+"/mcp/newrelic", map[string]string{"API-Key": "trigger-http-500"}, map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "query.serverVersion",
			"arguments": map[string]any{},
		},
	})
	if !httpErrResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected isError=true for HTTP 500, got %v", httpErrResp)
	}
}

func TestGraphQLAdapterRejectsInsecureURL(t *testing.T) {
	_, err := graphql.NewHandler(graphql.Config{
		Endpoints: map[string]graphql.EndpointConfig{
			"bad": {URL: "http://api.newrelic.com/graphql"},
		},
	})
	if err == nil {
		t.Fatal("expected error for non-HTTPS non-loopback endpoint URL")
	}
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
