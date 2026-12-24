package routing

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
	UpstreamRateLimitedCode    = "upstream_rate_limited"
	UpstreamRateLimitedMessage = "Upstream model route is rate limited. Retry later."
)

const (
	maxRateLimitBodyBytes    = 4096
	maxRateLimitMessageBytes = 512
)

var safeIdentifierPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:/-]{1,64}$`)

// UpstreamRateLimit holds validated, safe fields extracted from an HTTP 429
// response returned by Broker or a downstream model-gateway hop.
type UpstreamRateLimit struct {
	Code              string
	Reason            string
	Route             string
	Message           string
	RetryAfterHeader  string
	RetryAfterSeconds *int64
	ResetsAt          *int64
	NonRetryable      bool
}

func sanitizeRetryAfterHeader(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 64 || strings.ContainsAny(trimmed, "\r\n") {
		return ""
	}
	return trimmed
}

func isNonRetryableRateLimitReason(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "usage_limit_reached", "insufficient_quota", "quota_exceeded":
		return true
	default:
		return false
	}
}

func extractInt64Field(m map[string]any, key string) *int64 {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 0 {
			return &n
		}
		if f, err := v.Float64(); err == nil && f >= 0 {
			n := int64(f)
			return &n
		}
	case float64:
		if v >= 0 {
			n := int64(v)
			return &n
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
			return &n
		}
	}
	return nil
}

func parseRateLimitBody(body []byte, retryAfterHeader string) *UpstreamRateLimit {
	rl := &UpstreamRateLimit{
		Code:             UpstreamRateLimitedCode,
		Message:          UpstreamRateLimitedMessage,
		RetryAfterHeader: sanitizeRetryAfterHeader(retryAfterHeader),
	}

	if len(body) > 0 && len(body) <= maxRateLimitBodyBytes {
		var payload map[string]any
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.UseNumber()
		if err := dec.Decode(&payload); err == nil && payload != nil {
			trustedBrokerEnvelope := false
			var source map[string]any
			if code, ok := payload["error"].(string); ok {
				if code == UpstreamRateLimitedCode {
					trustedBrokerEnvelope = true
				}
				if isNonRetryableRateLimitReason(code) {
					rl.Reason = strings.ToLower(strings.TrimSpace(code))
					rl.NonRetryable = true
				}
				source = payload
			} else if errObj, ok := payload["error"].(map[string]any); ok {
				if code, ok := errObj["code"].(string); ok && code == UpstreamRateLimitedCode {
					trustedBrokerEnvelope = true
				}
				if kind, ok := errObj["type"].(string); ok && isNonRetryableRateLimitReason(kind) {
					rl.Reason = strings.ToLower(strings.TrimSpace(kind))
					rl.NonRetryable = true
				}
				source = errObj
			}

			if source != nil {
				if reason, ok := source["reason"].(string); ok {
					trimmed := strings.TrimSpace(reason)
					if safeIdentifierPattern.MatchString(trimmed) {
						rl.Reason = strings.ToLower(trimmed)
					}
				}
				if route, ok := source["route"].(string); ok {
					trimmed := strings.TrimSpace(route)
					if safeIdentifierPattern.MatchString(trimmed) {
						rl.Route = trimmed
					}
				}
				if secs := extractInt64Field(source, "retry_after_seconds"); secs != nil {
					rl.RetryAfterSeconds = secs
				} else if secs := extractInt64Field(source, "resets_in_seconds"); secs != nil {
					rl.RetryAfterSeconds = secs
				}
				if resetsAt := extractInt64Field(source, "resets_at"); resetsAt != nil && *resetsAt > 0 {
					rl.ResetsAt = resetsAt
				}
				if trustedBrokerEnvelope {
					if msg, ok := source["message"].(string); ok {
						cleaned := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " "))
						if cleaned != "" {
							if len(cleaned) > maxRateLimitMessageBytes {
								cleaned = cleaned[:maxRateLimitMessageBytes]
							}
							rl.Message = cleaned
						}
					}
				}
			}
		}
	}

	if rl.RetryAfterHeader == "" && rl.RetryAfterSeconds != nil {
		rl.RetryAfterHeader = strconv.FormatInt(*rl.RetryAfterSeconds, 10)
	}
	if rl.RetryAfterSeconds == nil && rl.RetryAfterHeader != "" {
		if secs, err := strconv.ParseFloat(rl.RetryAfterHeader, 64); err == nil && secs >= 0 {
			n := int64(secs)
			rl.RetryAfterSeconds = &n
		}
	}
	if isNonRetryableRateLimitReason(rl.Reason) {
		rl.NonRetryable = true
	}
	return rl
}

// ParseUpstreamRateLimit extracts safe rate-limit metadata from an HTTP 429 response.
func ParseUpstreamRateLimit(resp *http.Response) (*UpstreamRateLimit, bool) {
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		return nil, false
	}
	var body []byte
	if resp.Body != nil {
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxRateLimitBodyBytes+1))
		if err == nil {
			body = b
		}
	}
	return parseRateLimitBody(body, resp.Header.Get("Retry-After")), true
}

// WriteUpstreamRateLimit writes a structured HTTP 429 JSON error response for the
// given inference route, preserving safe Retry-After and reset metadata without
// forwarding arbitrary raw upstream bytes.
func WriteUpstreamRateLimit(w http.ResponseWriter, route string, rl *UpstreamRateLimit) {
	if rl == nil {
		rl = &UpstreamRateLimit{
			Code:    UpstreamRateLimitedCode,
			Message: UpstreamRateLimitedMessage,
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if rl.RetryAfterHeader != "" {
		w.Header().Set("Retry-After", rl.RetryAfterHeader)
	}
	w.WriteHeader(http.StatusTooManyRequests)

	errObj := map[string]any{
		"type":    "rate_limit_error",
		"code":    UpstreamRateLimitedCode,
		"message": rl.Message,
	}
	if rl.Reason != "" {
		errObj["reason"] = rl.Reason
	}
	if rl.Route != "" {
		errObj["route"] = rl.Route
	}
	if rl.RetryAfterSeconds != nil {
		errObj["retry_after_seconds"] = *rl.RetryAfterSeconds
	}
	if rl.ResetsAt != nil {
		errObj["resets_at"] = *rl.ResetsAt
	}

	var body []byte
	if route == "messages" {
		body, _ = json.Marshal(map[string]any{
			"type":  "error",
			"error": errObj,
		})
	} else {
		body, _ = json.Marshal(map[string]any{
			"error": errObj,
		})
	}
	_, _ = w.Write(body)
}

// WriteUpstreamRejection handles structured non-200 Broker rejections (401 route_auth_expired
// and 429 upstream_rate_limited) consistently across streaming and non-streaming model gateway paths.
// Returns true when it wrote a response, or false when the caller should fall back to 502.
func WriteUpstreamRejection(w http.ResponseWriter, resp *http.Response, route string) bool {
	if resp == nil {
		return false
	}
	if IsRouteAuthExpired(resp) {
		WriteRouteAuthExpired(w, route)
		return true
	}
	if rl, ok := ParseUpstreamRateLimit(resp); ok {
		WriteUpstreamRateLimit(w, route, rl)
		return true
	}
	return false
}
