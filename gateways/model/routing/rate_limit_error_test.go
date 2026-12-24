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

func TestWriteUpstreamRejectionPreserves429AcrossRoutesAndShapes(t *testing.T) {
	cases := []struct {
		name        string
		route       string
		retryAfter  string
		body        string
		wantMessage string
		wantReason  string
		wantRetry   string
		wantResets  int64
	}{
		{
			name:        "broker flat quota exhaustion on responses",
			route:       "responses",
			retryAfter:  "175876",
			body:        `{"error":"upstream_rate_limited","reason":"usage_limit_reached","route":"chatgpt","retry_after_seconds":175876,"resets_at":1798322468,"message":"Upstream model route 'chatgpt' reached its usage limit (usage_limit_reached). Resets in ~2d 0h."}`,
			wantMessage: "Upstream model route 'chatgpt' reached its usage limit (usage_limit_reached). Resets in ~2d 0h.",
			wantReason:  "usage_limit_reached",
			wantRetry:   "175876",
			wantResets:  1798322468,
		},
		{
			name:        "openai nested envelope re-parsed through agentgateway on chat/completions",
			route:       "chat/completions",
			retryAfter:  "175876",
			body:        `{"error":{"type":"rate_limit_error","code":"upstream_rate_limited","reason":"usage_limit_reached","route":"chatgpt","retry_after_seconds":175876,"resets_at":1798322468,"message":"Upstream model route 'chatgpt' reached its usage limit."}}`,
			wantMessage: "Upstream model route 'chatgpt' reached its usage limit.",
			wantReason:  "usage_limit_reached",
			wantRetry:   "175876",
			wantResets:  1798322468,
		},
		{
			name:        "anthropic nested envelope re-parsed through agentgateway on messages",
			route:       "messages",
			retryAfter:  "60",
			body:        `{"type":"error","error":{"type":"rate_limit_error","code":"upstream_rate_limited","reason":"rate_limit_error","route":"claude-sub","retry_after_seconds":60,"message":"Upstream model route 'claude-sub' is rate limited."}}`,
			wantMessage: "Upstream model route 'claude-sub' is rate limited.",
			wantReason:  "rate_limit_error",
			wantRetry:   "60",
		},
		{
			name:        "untrusted non-broker 429 does not echo raw diagnostic text",
			route:       "responses",
			retryAfter:  "30",
			body:        `raw secret private upstream diagnostic`,
			wantMessage: routing.UpstreamRateLimitedMessage,
			wantRetry:   "30",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json")
			if tc.retryAfter != "" {
				hdr.Set("Retry-After", tc.retryAfter)
			}
			resp := &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			}

			rec := httptest.NewRecorder()
			handled := routing.WriteUpstreamRejection(rec, resp, tc.route)
			if !handled {
				t.Fatalf("expected WriteUpstreamRejection to handle 429")
			}
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("got status %d, want 429", rec.Code)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Fatalf("got Retry-After %q, want %q", got, tc.wantRetry)
			}
			if strings.Contains(rec.Body.String(), "private upstream diagnostic") {
				t.Fatalf("raw upstream diagnostic leaked into response: %s", rec.Body.String())
			}

			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("invalid JSON response: %v (%s)", err, rec.Body.String())
			}
			if tc.route == "messages" && payload["type"] != "error" {
				t.Fatalf("messages route missing top-level type=error: %s", rec.Body.String())
			}
			errObj, ok := payload["error"].(map[string]any)
			if !ok {
				t.Fatalf("missing error object: %s", rec.Body.String())
			}
			if errObj["code"] != routing.UpstreamRateLimitedCode {
				t.Fatalf("got code %v, want %s", errObj["code"], routing.UpstreamRateLimitedCode)
			}
			if errObj["message"] != tc.wantMessage {
				t.Fatalf("got message %q, want %q", errObj["message"], tc.wantMessage)
			}
			if tc.wantReason != "" && errObj["reason"] != tc.wantReason {
				t.Fatalf("got reason %v, want %q", errObj["reason"], tc.wantReason)
			}
			if tc.wantResets > 0 {
				if got, ok := errObj["resets_at"].(float64); !ok || int64(got) != tc.wantResets {
					t.Fatalf("got resets_at %v, want %d", errObj["resets_at"], tc.wantResets)
				}
			}
		})
	}
}

func TestWriteUpstreamRejectionLeaves502Unhandled(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusBadGateway,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("private upstream diagnostic")),
	}
	rec := httptest.NewRecorder()
	if routing.WriteUpstreamRejection(rec, resp, "responses") {
		t.Fatalf("expected 502 not to be handled by WriteUpstreamRejection")
	}
}
