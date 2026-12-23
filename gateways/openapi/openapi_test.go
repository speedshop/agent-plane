package openapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/speedshop/agent-plane/gateways/openapi"
)

func TestOpenAPIAdapterServesToolsAndForwardsAuthHeaders(t *testing.T) {
	var capturedMethod, capturedPath, capturedQuery, capturedAuth, capturedDDAPI, capturedDDApp, capturedBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		capturedQuery = r.URL.RawQuery
		capturedAuth = r.Header.Get("Authorization")
		capturedDDAPI = r.Header.Get("DD-API-KEY")
		capturedDDApp = r.Header.Get("DD-APPLICATION-KEY")
		b, _ := io.ReadAll(r.Body)
		capturedBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"issues":[{"id":"123"}]}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	sentrySpecPath := filepath.Join(dir, "sentry.json")
	sentrySpec := `{
		"openapi": "3.0.3",
		"info": {"title": "Sentry REST", "version": "1.0"},
		"paths": {
			"/api/0/projects/{organization_slug}/{project_slug}/issues/": {
				"get": {
					"tags": ["Projects"],
					"operationId": "listProjectIssues",
					"summary": "List issues for a project",
					"parameters": [
						{"name": "organization_slug", "in": "path", "required": true, "schema": {"type": "string"}},
						{"name": "project_slug", "in": "path", "required": true, "schema": {"type": "string"}},
						{"name": "query", "in": "query", "required": false, "schema": {"type": "string"}}
					]
				},
				"post": {
					"tags": ["Projects"],
					"operationId": "createProjectNote",
					"summary": "Create note",
					"parameters": [
						{"name": "organization_slug", "in": "path", "required": true, "schema": {"type": "string"}},
						{"name": "project_slug", "in": "path", "required": true, "schema": {"type": "string"}}
					],
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/NotePayload"}
							}
						}
					}
				}
			}
		},
		"components": {
			"schemas": {
				"NotePayload": {
					"type": "object",
					"required": ["text"],
					"properties": {
						"text": {"type": "string"}
					}
				}
			}
		}
	}`
	if err := os.WriteFile(sentrySpecPath, []byte(sentrySpec), 0o600); err != nil {
		t.Fatal(err)
	}

	ddSpecPath := filepath.Join(dir, "datadog.yaml")
	ddSpec := `openapi: 3.0.3
info:
  title: Datadog REST
  version: "1.0"
paths:
  /api/v1/monitor/{monitor_id}:
    get:
      tags:
        - Monitors
      operationId: getMonitor
      summary: Get monitor details
      parameters:
        - name: monitor_id
          in: path
          required: true
          schema:
            type: integer
`
	if err := os.WriteFile(ddSpecPath, []byte(ddSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := openapi.NewHandler(openapi.Config{
		Specs: map[string]openapi.SpecConfig{
			"sentry-api": {SpecPath: sentrySpecPath, BaseURL: upstream.URL},
			"datadog-v1": {SpecPath: ddSpecPath, BaseURL: upstream.URL},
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
	healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 /health, got %d", healthResp.StatusCode)
	}

	listResp := postRPC(t, srv.Client(), srv.URL+"/mcp/sentry-api", map[string]string{}, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d: %v", len(tools), tools)
	}
	firstName := tools[0].(map[string]any)["name"].(string)
	secondName := tools[1].(map[string]any)["name"].(string)
	if firstName != "projects.createProjectNote" || secondName != "projects.listProjectIssues" {
		t.Fatalf("unexpected tool names: %q, %q", firstName, secondName)
	}

	callResp := postRPC(t, srv.Client(), srv.URL+"/mcp/sentry-api", map[string]string{
		"Authorization": "Bearer sntrys_test_token",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "projects.listProjectIssues",
			"arguments": map[string]any{
				"organization_slug": "ongoody",
				"project_slug":      "backend",
				"query":             "is:unresolved",
			},
		},
	})
	if callResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected non-error tool result, got %v", callResp)
	}
	if capturedMethod != "GET" || capturedPath != "/api/0/projects/ongoody/backend/issues/" || capturedQuery != "query=is%3Aunresolved" {
		t.Fatalf("unexpected upstream request: %s %s?%s", capturedMethod, capturedPath, capturedQuery)
	}
	if capturedAuth != "Bearer sntrys_test_token" {
		t.Fatalf("expected forwarded Authorization, got %q", capturedAuth)
	}

	postRPC(t, srv.Client(), srv.URL+"/mcp/sentry-api", map[string]string{
		"Authorization": "Bearer sntrys_test_token",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "projects.createProjectNote",
			"arguments": map[string]any{
				"organization_slug": "ongoody",
				"project_slug":      "backend",
				"body":              map[string]any{"text": "checked"},
			},
		},
	})
	if capturedMethod != "POST" || capturedBody != `{"text":"checked"}` {
		t.Fatalf("unexpected POST body: %s %s", capturedMethod, capturedBody)
	}

	ddResp := postRPC(t, srv.Client(), srv.URL+"/mcp/datadog-v1", map[string]string{
		"DD-API-KEY":         "dd_api_123",
		"DD-APPLICATION-KEY": "dd_app_456",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "monitors.getMonitor",
			"arguments": map[string]any{"monitor_id": 42},
		},
	})
	if ddResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected non-error datadog result, got %v", ddResp)
	}
	if capturedPath != "/api/v1/monitor/42" || capturedDDAPI != "dd_api_123" || capturedDDApp != "dd_app_456" {
		t.Fatalf("unexpected datadog upstream call: path=%q api=%q app=%q", capturedPath, capturedDDAPI, capturedDDApp)
	}

	traversalResp := postRPC(t, srv.Client(), srv.URL+"/mcp/sentry-api", map[string]string{}, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "projects.listProjectIssues",
			"arguments": map[string]any{
				"organization_slug": "../admin",
				"project_slug":      "backend",
			},
		},
	})
	if !traversalResp["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("expected path traversal rejection, got %v", traversalResp)
	}
}

func TestOpenAPIAdapterRejectsInsecureBaseURL(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(specPath, []byte(`{"openapi":"3.0.3","paths":{"/me":{"get":{"operationId":"me"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := openapi.NewHandler(openapi.Config{
		Specs: map[string]openapi.SpecConfig{
			"bad": {SpecPath: specPath, BaseURL: "http://example.com"},
		},
	})
	if err == nil {
		t.Fatal("expected error for non-HTTPS non-loopback base_url")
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
