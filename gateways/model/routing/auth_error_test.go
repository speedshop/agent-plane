package routing_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

func TestIsRouteAuthExpired(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{
			name:   "broker flat error code on 401",
			status: http.StatusUnauthorized,
			body:   `{"error":"route_auth_expired","message":"ignored raw text"}`,
			want:   true,
		},
		{
			name:   "openai nested error code on 401",
			status: http.StatusUnauthorized,
			body:   `{"error":{"type":"authentication_error","code":"route_auth_expired","message":"x"}}`,
			want:   true,
		},
		{
			name:   "anthropic nested error code on 401",
			status: http.StatusUnauthorized,
			body:   `{"type":"error","error":{"type":"authentication_error","code":"route_auth_expired","message":"x"}}`,
			want:   true,
		},
		{
			name:   "rejects non-401 status even with matching code",
			status: http.StatusBadGateway,
			body:   `{"error":"route_auth_expired"}`,
			want:   false,
		},
		{
			name:   "rejects unrelated 401 error",
			status: http.StatusUnauthorized,
			body:   `{"error":"unauthorized"}`,
			want:   false,
		},
		{
			name:   "rejects non-json body",
			status: http.StatusUnauthorized,
			body:   `raw upstream secret token_expired`,
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tc.status,
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}
			got := routing.IsRouteAuthExpired(resp)
			if got != tc.want {
				t.Fatalf("IsRouteAuthExpired(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestWriteRouteAuthExpiredEmitsFixedSafeEnvelopes(t *testing.T) {
	for _, route := range []string{"responses", "chat/completions"} {
		rec := httptest.NewRecorder()
		routing.WriteRouteAuthExpired(rec, route)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("route %s: got status %d, want 401", route, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("route %s: got Cache-Control %q, want no-store", route, got)
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("route %s: invalid JSON: %v", route, err)
		}
		errObj, ok := payload["error"].(map[string]any)
		if !ok {
			t.Fatalf("route %s: missing error object: %s", route, rec.Body.String())
		}
		if errObj["code"] != routing.RouteAuthExpiredCode {
			t.Fatalf("route %s: got code %v, want %s", route, errObj["code"], routing.RouteAuthExpiredCode)
		}
		if errObj["message"] != routing.RouteAuthExpiredMessage {
			t.Fatalf("route %s: got message %v, want static message", route, errObj["message"])
		}
	}

	rec := httptest.NewRecorder()
	routing.WriteRouteAuthExpired(rec, "messages")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("messages: got status %d, want 401", rec.Code)
	}
	var msgPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &msgPayload); err != nil {
		t.Fatalf("messages: invalid JSON: %v", err)
	}
	if msgPayload["type"] != "error" {
		t.Fatalf("messages: got type %v, want error", msgPayload["type"])
	}
	errObj := msgPayload["error"].(map[string]any)
	if errObj["code"] != routing.RouteAuthExpiredCode || errObj["message"] != routing.RouteAuthExpiredMessage {
		t.Fatalf("messages: unexpected error object: %v", errObj)
	}
}
