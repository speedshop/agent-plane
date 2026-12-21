package model

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
	"github.com/speedshop/agent-plane/gateways/model/routing"
)

const (
	maxRequest        = 8 << 20
	maxStream         = 16 << 20
	agentgateway      = "http://127.0.0.1:18080"
	agentgatewayReady = "http://127.0.0.1:18083/healthz/ready"
	broker            = "http://localhost/v1/inference/"
)

var (
	identity = regexp.MustCompile("^[0-9a-f]{32}$")
	secret   = regexp.MustCompile("^[0-9a-f]{64}$")
	proof    = regexp.MustCompile(`^v1\.[0-9]{1,12}\.[0-9a-f]{32}\.[0-9a-f]{64}$`)
	modelID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,199}$`)
)

type gateway struct {
	token    string
	upstream *http.Client
	local    *http.Client
	permits  chan struct{}
	calls    sync.Map
}

type protocol struct {
	route    string
	provider string
}

type inferenceCall struct {
	protocol     protocol
	model        string
	wireModel    string
	thinking     any
	outputConfig any
	forwarded    atomic.Bool
	completed    atomic.Bool
}

type exchange struct {
	Ticket  string `json:"ticket"`
	Session string `json:"session_id"`
	Number  int64  `json:"request_number"`
	Limit   int64  `json:"request_limit"`
}

func gatewayTokenPath() string {
	if path := strings.TrimSpace(os.Getenv("GATEWAY_TOKEN_FILE")); path != "" {
		return path
	}
	return "/config/gateway.token"
}

func gatewaySocketPath() string {
	if sock := strings.TrimSpace(os.Getenv("GATEWAY_SOCKET")); sock != "" {
		return sock
	}
	return "/tmp/gateway.sock"
}

func agentgatewayBinaryPath() string {
	if bin := strings.TrimSpace(os.Getenv("GATEWAY_AGENTGATEWAY_BIN")); bin != "" {
		return bin
	}
	return "/app/agentgateway"
}

func agentgatewayConfigPath() string {
	if cfg := strings.TrimSpace(os.Getenv("GATEWAY_AGENTGATEWAY_CONFIG")); cfg != "" {
		return cfg
	}
	return "/app/ap/config.yaml"
}

func brokerSocketPath() string {
	if sock := strings.TrimSpace(os.Getenv("GATEWAY_BROKER_SOCKET")); sock != "" {
		return sock
	}
	return "/tmp/broker.sock"
}

func brokerInferenceBaseURL() string {
	if base := strings.TrimRight(strings.TrimSpace(os.Getenv("GATEWAY_BROKER_URL")), "/"); base != "" {
		return base + "/v1/inference/"
	}
	return broker
}

func client(unix bool) *http.Client {
	sockPath := ""
	if unix && strings.TrimSpace(os.Getenv("GATEWAY_BROKER_URL")) == "" {
		sockPath = brokerSocketPath()
	}
	return gwhttp.NewBrokerClient(sockPath, 0, 245*time.Second)
}

func post(ctx context.Context, c *http.Client, url string, data []byte, bearer string, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.Do(req)
}

func refuse(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

type streamMode uint8

const (
	streamModeSSE streamMode = iota
	streamModeNonStreamingProbe
)

func readRequest(w http.ResponseWriter, r *http.Request, allowNonStream bool) (map[string]any, string, streamMode, bool) {
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
		refuse(w, 400)
		return nil, "", streamModeSSE, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest))
	decoder.UseNumber()
	var request map[string]any
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
		refuse(w, 400)
		return nil, "", streamModeSSE, false
	}
	model, _ := request["model"].(string)
	if !modelID.MatchString(model) {
		refuse(w, 400)
		return nil, "", streamModeSSE, false
	}
	streamVal, hasStream := request["stream"]
	switch {
	case hasStream && streamVal == true:
		return request, model, streamModeSSE, true
	case allowNonStream && (!hasStream || streamVal == false):
		return request, model, streamModeNonStreamingProbe, true
	default:
		refuse(w, 400)
		return nil, "", streamModeSSE, false
	}
}

func upgradeNonStreamingMessagesToSSE(request map[string]any) {
	request["stream"] = true
}

func encodeRequest(w http.ResponseWriter, request map[string]any, model string) ([]byte, bool) {
	request["model"] = model
	data, err := json.Marshal(request)
	if err != nil || len(data) > maxRequest {
		refuse(w, 400)
		return nil, false
	}
	return data, true
}

func hasRemoteContentSource(value any) bool {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if hasRemoteContentSource(item) {
				return true
			}
		}
	case map[string]any:
		for key, item := range value {
			switch strings.ToLower(key) {
			case "file_url":
				return true
			case "source":
				if source, ok := item.(map[string]any); ok {
					for name, kind := range source {
						if strings.EqualFold(name, "type") && kind == "url" {
							return true
						}
					}
				}
			}
			if hasRemoteContentSource(item) {
				return true
			}
		}
	}
	return false
}

func unsupportedRequest(request map[string]any, route string) bool {
	for key, value := range request {
		field := strings.ToLower(key)
		switch field {
		case "fallbacks", "mcp_servers":
			return true
		case "model", "stream":
			if key != field {
				return true
			}
		case "messages", "system", "input", "instructions":
			if hasRemoteContentSource(value) {
				return true
			}
		}
	}
	if route == "responses" {
		switch v := request["input"].(type) {
		case []any:
			return len(v) == 0
		case string:
			return strings.TrimSpace(v) == ""
		default:
			return true
		}
	}
	_, ok := request["messages"].([]any)
	return !ok
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(values[0], "Bearer ")
}

func (g *gateway) authorize(ctx context.Context, id, route, model, signed string) (exchange, int) {
	var grant exchange
	data, err := json.Marshal(map[string]string{"harness_id": id, "route": route, "model": model, "proof": signed})
	if err != nil {
		return grant, 400
	}
	reply, err := routing.PostBrokerWithRetry(ctx, g.upstream, brokerInferenceBaseURL()+"exchange", data, g.token, nil, -1, 5*time.Second)
	if err != nil {
		return grant, 502
	}
	defer reply.Body.Close()
	if reply.StatusCode == 403 || reply.StatusCode == 429 {
		return grant, reply.StatusCode
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, 4097))
	if err != nil || len(body) > 4096 || reply.StatusCode != 200 || json.Unmarshal(body, &grant) != nil || !secret.MatchString(grant.Ticket) || !identity.MatchString(grant.Session) || grant.Number <= 0 || grant.Limit <= 0 {
		return grant, 502
	}
	if grant.Number > grant.Limit {
		return grant, 429
	}
	return grant, 200
}

func (g *gateway) ingress(p protocol) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		signed := bearer(r)
		if !identity.MatchString(id) || !proof.MatchString(signed) {
			refuse(w, 401)
			return
		}
		select {
		case g.permits <- struct{}{}:
			defer func() { <-g.permits }()
		default:
			refuse(w, 429)
			return
		}
		request, model, mode, ok := readRequest(w, r, p.route == "messages")
		if !ok {
			return
		}
		wireModel := strings.TrimPrefix(model, p.provider+"/")
		if !modelID.MatchString(wireModel) || unsupportedRequest(request, p.route) {
			refuse(w, 400)
			return
		}
		if mode == streamModeNonStreamingProbe {
			upgradeNonStreamingMessagesToSSE(request)
		}
		routing.NormalizeThinkingRequest(p.route, request)
		if p.route == "responses" {
			data, ok := encodeRequest(w, request, model)
			if !ok {
				return
			}
			grant, status := g.authorize(r.Context(), id, p.route, model, signed)
			if status != 200 {
				refuse(w, status)
				return
			}
			log.Printf("session=%s request=%d limit=%d", grant.Session, grant.Number, grant.Limit)
			response, err := routing.PostBrokerWithRetry(r.Context(), g.upstream, brokerInferenceBaseURL()+p.route, data, g.token, map[string]string{"X-Agent-Plane-Ticket": grant.Ticket}, -1, 0)
			stream(w, response, err, p, func() bool { return true })
			return
		}
		data, ok := encodeRequest(w, request, p.provider+"/"+wireModel)
		if !ok {
			return
		}
		grant, status := g.authorize(r.Context(), id, p.route, model, signed)
		if status != 200 {
			refuse(w, status)
			return
		}
		call := &inferenceCall{
			protocol:     p,
			model:        model,
			wireModel:    wireModel,
			thinking:     request["thinking"],
			outputConfig: request["output_config"],
		}
		if _, exists := g.calls.LoadOrStore(grant.Ticket, call); exists {
			refuse(w, 502)
			return
		}
		defer g.calls.Delete(grant.Ticket)
		log.Printf("session=%s request=%d limit=%d", grant.Session, grant.Number, grant.Limit)
		headers := map[string]string{"Accept": "text/event-stream"}
		if p.route == "messages" {
			headers["Anthropic-Version"] = "2023-06-01"
		}
		var response *http.Response
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			response, err = post(r.Context(), g.local, agentgateway+"/v1/"+p.route, data, grant.Ticket, headers)
			retryable := err != nil || (response != nil && (response.StatusCode == 502 || response.StatusCode == 503 || response.StatusCode == 504))
			if !retryable || call.forwarded.Load() || attempt == 2 || r.Context().Err() != nil {
				break
			}
			if response != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				_ = response.Body.Close()
			}
			select {
			case <-r.Context().Done():
			case <-time.After(time.Duration(100*(attempt+1)) * time.Millisecond):
			}
		}
		if mode == streamModeNonStreamingProbe {
			collectMessagesJSON(w, response, err, p, call.completed.Load)
		} else {
			stream(w, response, err, p, call.completed.Load)
		}
	}
}

func (g *gateway) egress(p protocol) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ticket := bearer(r)
		if p.route == "messages" {
			ticket = r.Header.Get("X-Api-Key")
		}
		if !secret.MatchString(ticket) {
			refuse(w, 403)
			return
		}
		entry, ok := g.calls.Load(ticket)
		if !ok {
			refuse(w, 403)
			return
		}
		call := entry.(*inferenceCall)
		request, model, _, ok := readRequest(w, r, false)
		if !ok {
			return
		}
		if call.protocol != p || call.wireModel != model || !call.forwarded.CompareAndSwap(false, true) {
			refuse(w, 403)
			return
		}
		if call.thinking != nil {
			if _, has := request["thinking"]; !has {
				request["thinking"] = call.thinking
			}
		}
		if call.outputConfig != nil {
			if _, has := request["output_config"]; !has {
				request["output_config"] = call.outputConfig
			}
		}
		routing.NormalizeThinkingRequest(p.route, request)
		data, ok := encodeRequest(w, request, call.model)
		if !ok {
			return
		}
		response, err := routing.PostBrokerWithRetry(r.Context(), g.upstream, brokerInferenceBaseURL()+p.route, data, g.token, map[string]string{"X-Agent-Plane-Ticket": ticket}, -1, 0)
		stream(w, response, err, p, func() bool {
			call.completed.Store(true)
			return true
		})
	}
}

func gatewayServer(mux *http.ServeMux) *http.Server {
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16384}
}

func run() error {
	token, err := os.ReadFile(gatewayTokenPath())
	if err != nil {
		return err
	}
	g := gateway{token: strings.TrimSuffix(string(token), "\n"), upstream: client(true), local: client(false), permits: make(chan struct{}, 16)}
	if !secret.MatchString(g.token) {
		return errors.New("invalid gateway token")
	}
	ingress, egress := http.NewServeMux(), http.NewServeMux()
	routeCfg := routing.ConfigFromEnv(g.token)
	if routeCfg.BrokerURL == "" && routeCfg.BrokerSocket == "" {
		routeCfg.BrokerSocket = brokerSocketPath()
		routeCfg.BrokerURL = "http://localhost"
	}
	dynamicRouter, err := routing.NewHandler(routeCfg)
	if err != nil {
		return err
	}
	for _, p := range []protocol{{"chat/completions", "openai"}, {"messages", "anthropic"}, {"responses", "openai"}} {
		ingress.HandleFunc("POST /v1/harnesses/{id}/"+p.route, g.ingress(p))
		ingress.Handle("POST /v1/route/"+p.route, dynamicRouter)
		if p.route != "responses" {
			egress.HandleFunc("POST /v1/"+p.route, g.egress(p))
		}
	}
	ingress.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(g.token), []byte(bearer(r))) != 1 {
			refuse(w, 401)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", agentgatewayReady, nil)
		if err != nil {
			refuse(w, 500)
			return
		}
		res, err := g.local.Do(req)
		if err != nil {
			refuse(w, 503)
			return
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			refuse(w, 503)
			return
		}
		w.WriteHeader(204)
	})
	back, err := net.Listen("tcp4", "127.0.0.1:18081")
	if err != nil {
		return err
	}
	defer back.Close()
	socket := gatewaySocketPath()
	dir, err := os.MkdirTemp(filepath.Dir(socket), ".gw-")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	front, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		return err
	}
	defer front.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	configBytes, err := os.ReadFile(agentgatewayConfigPath())
	if err != nil {
		return err
	}
	child, stopChild := context.WithCancel(context.Background())
	defer stopChild()
	cmd := exec.CommandContext(child, agentgatewayBinaryPath(), "-c", string(configBytes))
	cmd.Env = []string{"HOME=/tmp"}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 3)
	go func() { done <- cmd.Wait() }()
	public, internal := gatewayServer(ingress), gatewayServer(egress)
	go func() { done <- internal.Serve(back) }()
	go func() { done <- public.Serve(front) }()
	if err := publish(ctx, g.local, front.Addr().String(), socket, done); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		deadline, finish := context.WithTimeout(context.Background(), 5*time.Minute)
		defer finish()
		if err := public.Shutdown(deadline); err != nil {
			return err
		}
		return internal.Shutdown(deadline)
	case err := <-done:
		return fmt.Errorf("gateway component exited: %v", err)
	}
}

func publish(ctx context.Context, client *http.Client, next, path string, done <-chan error) error {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, agentgatewayReady, nil)
		if err != nil {
			return err
		}
		if res, err := client.Do(req); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket == 0 {
					return errors.New("gateway path is not a socket")
				}
				return os.Rename(next, path)
			}
		}
		select {
		case err := <-done:
			return fmt.Errorf("gateway exited before readiness: %v", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Run starts the model gateway process until interrupted or a component exits.
func Run(args []string) error {
	fs := flag.NewFlagSet("model", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return run()
}
