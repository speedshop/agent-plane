package routing

import (
	"encoding/json"
	"io"
	"net/http"
)

const (
	RouteAuthExpiredCode    = "route_auth_expired"
	RouteAuthExpiredMessage = "Model route authentication expired or was rejected by upstream provider. Rotate the route credential in Broker (run 'ap doctor' for details)."
)

const maxAuthErrorBodyBytes = 4096

// IsRouteAuthExpired reports whether an upstream broker or gateway response
// carries the structured route_auth_expired error code on HTTP 401.
func IsRouteAuthExpired(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusUnauthorized || resp.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthErrorBodyBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxAuthErrorBodyBytes {
		return false
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	if code, ok := payload["error"].(string); ok {
		return code == RouteAuthExpiredCode
	}
	if errObj, ok := payload["error"].(map[string]any); ok {
		if code, ok := errObj["code"].(string); ok && code == RouteAuthExpiredCode {
			return true
		}
	}
	return false
}

// WriteRouteAuthExpired writes a fixed, non-retryable 401 JSON error response
// for the given inference route without forwarding any raw upstream bytes.
func WriteRouteAuthExpired(w http.ResponseWriter, route string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)

	var body []byte
	if route == "messages" {
		body, _ = json.Marshal(map[string]any{
			"type": "error",
			"error": map[string]string{
				"type":    "authentication_error",
				"code":    RouteAuthExpiredCode,
				"message": RouteAuthExpiredMessage,
			},
		})
	} else {
		body, _ = json.Marshal(map[string]any{
			"error": map[string]string{
				"type":    "authentication_error",
				"code":    RouteAuthExpiredCode,
				"message": RouteAuthExpiredMessage,
			},
		})
	}
	_, _ = w.Write(body)
}
