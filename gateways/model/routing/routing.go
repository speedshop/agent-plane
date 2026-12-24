package routing

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

const (
	DefaultMaxBodyBytes = 8 << 20
	maxResolveBodyBytes = 16 << 10
)

// Config configures the dynamic model routing handler and Broker resolver client.
type Config struct {
	BrokerURL      string
	BrokerSocket   string
	BrokerToken    string
	BrokerClient   *http.Client
	UpstreamClient *http.Client
	MaxBodyBytes   int64
}

// ConfigFromEnv builds a Config from GATEWAY_BROKER_URL and GATEWAY_BROKER_SOCKET.
func ConfigFromEnv(token string) Config {
	cfg := Config{
		BrokerURL:    strings.TrimSpace(os.Getenv("GATEWAY_BROKER_URL")),
		BrokerSocket: strings.TrimSpace(os.Getenv("GATEWAY_BROKER_SOCKET")),
		BrokerToken:  token,
	}
	if cfg.BrokerSocket != "" && cfg.BrokerURL == "" {
		cfg.BrokerURL = "http://localhost"
	}
	return cfg
}

// ResolveRequest is sent to Broker POST /v1/inference/resolve.
type ResolveRequest struct {
	Harness         string   `json:"harness,omitempty"`
	ModelID         string   `json:"model_id,omitempty"`
	InferencePolicy string   `json:"inference_policy,omitempty"`
	Compartment     string   `json:"compartment,omitempty"`
	ExcludeRoutes   []string `json:"exclude_routes,omitempty"`
	HarnessID       string   `json:"harness_id,omitempty"`
	SessionID       string   `json:"session_id,omitempty"`
}

// ResolvedRoute is returned by Broker POST /v1/inference/resolve.
// Raw upstream credentials are never returned to gateways; Broker injects them on egress.
type ResolvedRoute struct {
	RouteName            string   `json:"route_name"`
	Provider             string   `json:"provider"`
	Billing              string   `json:"billing"`
	UpstreamURL          string   `json:"upstream_url"`
	CredentialConfigured bool     `json:"credential_configured,omitempty"`
	AuthMode             string   `json:"auth_mode"`
	AllowedHarnesses     []string `json:"allowed_harnesses"`
	Priority             int      `json:"priority"`
}

// ResolveError represents an explicit HTTP rejection from Broker /v1/inference/resolve.
type ResolveError struct {
	StatusCode int
	Code       string
}

func (e *ResolveError) Error() string {
	return fmt.Sprintf("broker resolve rejected (%d): %s", e.StatusCode, e.Code)
}

// Resolver queries Broker's /v1/inference/resolve endpoint.
type Resolver struct {
	brokerURL string
	token     string
	client    *http.Client
}

// NewResolver constructs a Resolver from Config.
func NewResolver(cfg Config) (*Resolver, error) {
	brokerURL := strings.TrimRight(strings.TrimSpace(cfg.BrokerURL), "/")
	if brokerURL == "" && cfg.BrokerSocket != "" {
		brokerURL = "http://localhost"
	}
	if brokerURL == "" {
		return nil, errors.New("broker URL or socket is required")
	}
	if cfg.BrokerToken == "" {
		return nil, errors.New("broker token is required")
	}

	httpClient := cfg.BrokerClient
	if httpClient == nil {
		httpClient = gwhttp.NewBrokerClient(cfg.BrokerSocket, 10*time.Second, 10*time.Second)
	}

	return &Resolver{
		brokerURL: brokerURL,
		token:     cfg.BrokerToken,
		client:    httpClient,
	}, nil
}

// Resolve asks Broker for the highest-priority eligible route.
func (r *Resolver) Resolve(ctx context.Context, req ResolveRequest) (ResolvedRoute, error) {
	var resolved ResolvedRoute
	payload, err := json.Marshal(req)
	if err != nil {
		return resolved, err
	}

	resp, err := PostBrokerWithRetry(ctx, r.client, r.brokerURL+"/v1/inference/resolve", payload, r.token, nil, -1, 5*time.Second)
	if err != nil {
		return resolved, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResolveBodyBytes+1))
	if err != nil || len(body) > maxResolveBodyBytes {
		return resolved, errors.New("invalid broker resolve response")
	}

	if resp.StatusCode != http.StatusOK {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errPayload)
		code := errPayload.Error
		if code == "" {
			code = strings.ToLower(strings.ReplaceAll(http.StatusText(resp.StatusCode), " ", "_"))
		}
		return resolved, &ResolveError{StatusCode: resp.StatusCode, Code: code}
	}

	if err := json.Unmarshal(body, &resolved); err != nil || resolved.RouteName == "" {
		return resolved, errors.New("malformed broker resolve response")
	}
	return resolved, nil
}

// Handler forwards model inference requests through Access Broker's /v1/inference/egress
// endpoint (with dual-principal token exchange when a session identity token is presented)
// so raw upstream credentials never leave Broker.
type Handler struct {
	resolver           *Resolver
	brokerEgressClient *http.Client
	maxBodyBytes       int64
}

// NewHandler constructs a broker-proxied model routing HTTP handler.
func NewHandler(cfg Config) (*Handler, error) {
	resolver, err := NewResolver(cfg)
	if err != nil {
		return nil, err
	}

	egressClient := cfg.BrokerClient
	if egressClient == nil {
		egressClient = gwhttp.NewBrokerClient(cfg.BrokerSocket, 0, 245*time.Second)
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	return &Handler{
		resolver:           resolver,
		brokerEgressClient: egressClient,
		maxBodyBytes:       maxBody,
	}, nil
}

// ServeHTTP authenticates the caller, exchanges session identity tokens for a dual-principal
// broker token when applicable, forwards the request to Broker /v1/inference/egress, and
// retries the winning route on transient 429 responses.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	callerBearer := extractBearerToken(r.Header.Get("Authorization"))

	if (strings.TrimSpace(r.Header.Get("X-Agent-Plane-Session-Id")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Agent-Plane-Harness-Id")) != "") &&
		callerBearer == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	egressBearer := h.resolver.token
	if strings.HasPrefix(callerBearer, "ap_id_") {
		exchanged, status, code := h.exchangeToken(r.Context(), callerBearer)
		if code != "" {
			writeError(w, status, code)
			return
		}
		egressBearer = exchanged
	} else if strings.HasPrefix(h.resolver.token, "ap_svc_") {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyBytes+1))
	if err != nil || int64(len(body)) > h.maxBodyBytes {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	resolveReq, ok := buildResolveRequest(r, body)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	routeKind := routePathKind(r.URL.Path, "")
	if routeKind == "" {
		routeKind = "chat/completions"
	}
	normalizedBody := NormalizeThinkingBody(routeKind, body)

	resp, err := h.forwardViaBroker(r.Context(), r, resolveReq, routeKind, egressBearer, normalizedBody)
	if err != nil {
		writeError(w, http.StatusBadGateway, "broker_unavailable")
		return
	}

	const maxRateLimitRetries = 2
	const maxRateLimitRetryWait = 5 * time.Second
	for attempt := 0; attempt < maxRateLimitRetries && resp.StatusCode == http.StatusTooManyRequests; attempt++ {
		if !shouldRetryDynamic429(resp, maxRateLimitRetryWait) {
			break
		}
		delay := parseRetryAfterDelay(resp.Header.Get("Retry-After"), attempt)
		_ = resp.Body.Close()

		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-r.Context().Done():
				timer.Stop()
				writeError(w, http.StatusGatewayTimeout, "request_cancelled")
				return
			case <-timer.C:
			}
		}

		resp, err = h.forwardViaBroker(r.Context(), r, resolveReq, routeKind, egressBearer, normalizedBody)
		if err != nil {
			writeError(w, http.StatusBadGateway, "broker_unavailable")
			return
		}
	}
	defer resp.Body.Close()

	relayResponse(w, resp, resp.Header.Get("X-Agent-Plane-Route"))
}

func extractBearerToken(header string) string {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		return strings.TrimSpace(trimmed[7:])
	}
	return ""
}

func (h *Handler) exchangeToken(ctx context.Context, sessionToken string) (string, int, string) {
	tok, xerr := gwhttp.ExchangeBrokerToken(ctx, h.resolver.client, h.resolver.brokerURL+"/v1/tokens/exchange", h.resolver.token, sessionToken, maxResolveBodyBytes)
	if xerr == nil {
		return tok, http.StatusOK, ""
	}
	switch xerr.Kind {
	case "marshal":
		return "", http.StatusBadGateway, "marshal_error"
	case "request":
		return "", http.StatusBadGateway, "broker_request_error"
	case "unreachable":
		return "", http.StatusBadGateway, "broker_unavailable"
	case "http":
		code := xerr.BrokerCode
		if code == "" {
			code = "unauthorized"
		}
		status := xerr.StatusCode
		if status != http.StatusUnauthorized && status != http.StatusForbidden {
			status = http.StatusBadGateway
		}
		return "", status, code
	default:
		return "", http.StatusBadGateway, "invalid_broker_response"
	}
}

func (h *Handler) forwardViaBroker(ctx context.Context, incoming *http.Request, meta ResolveRequest, routeKind, bearer string, body []byte) (*http.Response, error) {
	headers := map[string]string{
		"X-Agent-Plane-Route-Path": routeKind,
	}
	if meta.Harness != "" {
		headers["X-Agent-Plane-Harness"] = meta.Harness
	}
	if meta.ModelID != "" {
		headers["X-Agent-Plane-Model"] = meta.ModelID
	}
	if meta.InferencePolicy != "" {
		headers["X-Agent-Plane-Inference-Policy"] = meta.InferencePolicy
	}
	if meta.Compartment != "" {
		headers["X-Agent-Plane-Compartment"] = meta.Compartment
	}
	if meta.HarnessID != "" {
		headers["X-Agent-Plane-Harness-Id"] = meta.HarnessID
	}
	if meta.SessionID != "" {
		headers["X-Agent-Plane-Session-Id"] = meta.SessionID
	}
	for _, header := range []string{"Accept", "Anthropic-Version", "Anthropic-Beta"} {
		if value := incoming.Header.Get(header); value != "" {
			headers[header] = value
		}
	}

	return PostBrokerWithRetry(ctx, h.brokerEgressClient, h.resolver.brokerURL+"/v1/inference/egress", body, bearer, headers, -1, 0)
}

func shouldRetryDynamic429(resp *http.Response, maxWait time.Duration) bool {
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		return false
	}
	rawRetryAfter := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if rawRetryAfter != "" {
		if secs, err := time.ParseDuration(rawRetryAfter + "s"); err == nil && secs > maxWait {
			return false
		}
	}
	if resp.Body == nil {
		return true
	}
	snippet, err := io.ReadAll(io.LimitReader(resp.Body, maxRateLimitBodyBytes))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{
		Reader: io.MultiReader(bytes.NewReader(snippet), resp.Body),
		Closer: resp.Body,
	}
	if err != nil {
		return true
	}
	rl := parseRateLimitBody(snippet, rawRetryAfter)
	if rl.NonRetryable {
		return false
	}
	if rl.RetryAfterSeconds != nil && time.Duration(*rl.RetryAfterSeconds)*time.Second > maxWait {
		return false
	}
	return true
}

func parseRetryAfterDelay(raw string, attempt int) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if secs, err := time.ParseDuration(raw + "s"); err == nil && secs >= 0 {
			if secs > 5*time.Second {
				return 5 * time.Second
			}
			return secs
		}
	}
	return time.Duration(50*(1<<attempt)) * time.Millisecond
}

func buildResolveRequest(r *http.Request, body []byte) (ResolveRequest, bool) {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil || payload == nil {
		return ResolveRequest{}, false
	}

	modelID, _ := payload["model"].(string)
	if headerModel := strings.TrimSpace(r.Header.Get("X-Agent-Plane-Model")); headerModel != "" {
		modelID = headerModel
	}

	harnessID := strings.TrimSpace(r.Header.Get("X-Agent-Plane-Harness-Id"))
	if harnessID == "" {
		harnessID = strings.TrimSpace(r.PathValue("id"))
	}

	req := ResolveRequest{
		Harness:         strings.TrimSpace(r.Header.Get("X-Agent-Plane-Harness")),
		ModelID:         modelID,
		InferencePolicy: strings.TrimSpace(r.Header.Get("X-Agent-Plane-Inference-Policy")),
		Compartment:     strings.TrimSpace(r.Header.Get("X-Agent-Plane-Compartment")),
		HarnessID:       harnessID,
		SessionID:       strings.TrimSpace(r.Header.Get("X-Agent-Plane-Session-Id")),
	}
	if req.ModelID == "" && req.HarnessID == "" && req.SessionID == "" {
		return ResolveRequest{}, false
	}
	return req, true
}

func canForward(route ResolvedRoute) bool {
	if route.AuthMode == "host_auth" {
		return false
	}
	return strings.TrimSpace(route.UpstreamURL) != ""
}

func routePathKind(incomingPath, upstreamURL string) string {
	for _, s := range []string{incomingPath, upstreamURL} {
		if strings.HasSuffix(s, "/messages") {
			return "messages"
		}
		if strings.HasSuffix(s, "/responses") {
			return "responses"
		}
	}
	return ""
}

// NormalizeThinkingRequest ensures Anthropic adaptive/enabled thinking requests
// request display="summarized" and OpenAI Responses reasoning requests request
// summary="detailed" so transcripts capture thinking/reasoning summaries even
// when harness CLIs default to omitted/updates/auto/concise.
func NormalizeThinkingRequest(route string, request map[string]any) bool {
	if request == nil {
		return false
	}
	switch route {
	case "messages":
		thinking, ok := request["thinking"].(map[string]any)
		if !ok {
			return false
		}
		kind, _ := thinking["type"].(string)
		if kind != "adaptive" && kind != "enabled" {
			return false
		}
		if disp, _ := thinking["display"].(string); strings.TrimSpace(disp) == "summarized" {
			return false
		}
		thinking["display"] = "summarized"
		return true
	case "responses":
		reasoning, ok := request["reasoning"].(map[string]any)
		if !ok {
			return false
		}
		if sum, _ := reasoning["summary"].(string); strings.TrimSpace(sum) == "detailed" {
			return false
		}
		reasoning["summary"] = "detailed"
		return true
	default:
		return false
	}
}

// NormalizeThinkingBody applies NormalizeThinkingRequest to a raw JSON request body.
func NormalizeThinkingBody(route string, body []byte) []byte {
	if route != "messages" && route != "responses" {
		return body
	}
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil || payload == nil {
		return body
	}
	if !NormalizeThinkingRequest(route, payload) {
		return body
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return body
	}
	return encoded
}

func relayResponse(w http.ResponseWriter, resp *http.Response, routeName string) {
	if contentType := resp.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.Header().Set("Cache-Control", "no-store")
	if retryAfter := sanitizeRetryAfterHeader(resp.Header.Get("Retry-After")); retryAfter != "" {
		w.Header().Set("Retry-After", retryAfter)
	}
	if routeName != "" {
		w.Header().Set("X-Agent-Plane-Route", routeName)
	}
	w.WriteHeader(resp.StatusCode)

	mediaType := strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0])
	if mediaType == "text/event-stream" {
		controller := http.NewResponseController(w)
		idleTimer := time.AfterFunc(300*time.Second, func() {
			_ = resp.Body.Close()
		})
		defer idleTimer.Stop()
		reader := bufio.NewReader(resp.Body)
		for {
			line, err := reader.ReadBytes('\n')
			if len(line) > 0 {
				idleTimer.Reset(300 * time.Second)
				_ = controller.SetWriteDeadline(time.Now().Add(60 * time.Second))
				if _, writeErr := w.Write(line); writeErr != nil {
					return
				}
				_ = controller.Flush()
			}
			if err != nil {
				return
			}
		}
	}

	_, _ = io.Copy(w, resp.Body)
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
