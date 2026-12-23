package stdio

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	protocolVersion      = "2025-03-26"
	maxRequestBytes      = 4 << 20
	maxStdoutLineBytes   = 16 << 20
	defaultTimeout       = 30 * time.Second
	defaultIdleTTL       = 5 * time.Minute
	defaultMaxProcesses  = 32
	defaultCleanPath     = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	defaultSSLCertFile   = "/etc/ssl/certs/ca-certificates.crt"
)

// ServerConfig describes one allowlisted stdio MCP server exposed over Streamable HTTP.
type ServerConfig struct {
	Command            string            `json:"command"`
	Args               []string          `json:"args,omitempty"`
	EnvHeaders         map[string]string `json:"env_headers,omitempty"`
	OptionalEnvHeaders map[string]string `json:"optional_env_headers,omitempty"`
	TimeoutSeconds     int               `json:"timeout_seconds,omitempty"`
}

// FileConfig is the JSON configuration file loaded by Run.
type FileConfig struct {
	Servers map[string]ServerConfig `json:"servers"`
}

// Config configures the stateless allowlisted stdio-to-MCP HTTP handler.
type Config struct {
	Servers        map[string]ServerConfig
	IdleTTL        time.Duration
	MaxProcesses   int
	DefaultTimeout time.Duration
	Logger         *log.Logger
}

// Handler serves Streamable HTTP MCP endpoints backed by isolated allowlisted stdio subprocesses.
type Handler struct {
	servers      map[string]*compiledServer
	serverNames  []string
	idleTTL      time.Duration
	maxProcesses int
	logger       *log.Logger

	mu       sync.Mutex
	pool     map[string]*stdioProcess
	closed   bool
	stopCh   chan struct{}
	reaperWg sync.WaitGroup
}

type compiledServer struct {
	slug               string
	command            string
	args               []string
	envHeaders         map[string]string
	optionalEnvHeaders map[string]string
	timeout            time.Duration
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type stdioProcess struct {
	key      string
	slug     string
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	callMu   sync.Mutex
	nextID   atomic.Int64
	done     chan struct{}
	waitErr  error

	pendingMu sync.Mutex
	pending   map[int64]chan rpcResponse

	lastUsed time.Time
	inUse    int
	dead     bool
}

var errPoolExhausted = errors.New("stdio process pool limit reached")

// NewHandler validates the static stdio server allowlist and returns a Streamable HTTP MCP handler.
func NewHandler(cfg Config) (*Handler, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("at least one stdio server is required")
	}

	idleTTL := cfg.IdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultIdleTTL
	}
	maxProcesses := cfg.MaxProcesses
	if maxProcesses <= 0 {
		maxProcesses = defaultMaxProcesses
	}
	fallbackTimeout := cfg.DefaultTimeout
	if fallbackTimeout <= 0 {
		fallbackTimeout = defaultTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	compiled := make(map[string]*compiledServer, len(cfg.Servers))
	names := make([]string, 0, len(cfg.Servers))
	for slug, sc := range cfg.Servers {
		cleanSlug := strings.TrimSpace(slug)
		if cleanSlug == "" || strings.ContainsAny(cleanSlug, "/\\ \t\r\n") {
			return nil, fmt.Errorf("invalid server slug %q", slug)
		}
		cmd := strings.TrimSpace(sc.Command)
		if cmd == "" {
			return nil, fmt.Errorf("server %q: command is required", cleanSlug)
		}

		reqHeaders := make(map[string]string, len(sc.EnvHeaders))
		for envName, hdrName := range sc.EnvHeaders {
			cleanEnv := strings.TrimSpace(envName)
			cleanHdr := strings.TrimSpace(hdrName)
			if cleanEnv == "" || strings.ContainsAny(cleanEnv, "=\x00\r\n") {
				return nil, fmt.Errorf("server %q: invalid env var name %q", cleanSlug, envName)
			}
			if cleanHdr == "" || strings.ContainsAny(cleanHdr, "\r\n:") {
				return nil, fmt.Errorf("server %q: invalid header name %q", cleanSlug, hdrName)
			}
			reqHeaders[cleanEnv] = cleanHdr
		}

		optHeaders := make(map[string]string, len(sc.OptionalEnvHeaders))
		for envName, hdrName := range sc.OptionalEnvHeaders {
			cleanEnv := strings.TrimSpace(envName)
			cleanHdr := strings.TrimSpace(hdrName)
			if cleanEnv == "" || strings.ContainsAny(cleanEnv, "=\x00\r\n") {
				return nil, fmt.Errorf("server %q: invalid optional env var name %q", cleanSlug, envName)
			}
			if cleanHdr == "" || strings.ContainsAny(cleanHdr, "\r\n:") {
				return nil, fmt.Errorf("server %q: invalid optional header name %q", cleanSlug, hdrName)
			}
			if _, overlap := reqHeaders[cleanEnv]; overlap {
				return nil, fmt.Errorf("server %q: env var %q cannot be both required and optional", cleanSlug, cleanEnv)
			}
			optHeaders[cleanEnv] = cleanHdr
		}

		timeout := fallbackTimeout
		if sc.TimeoutSeconds > 0 {
			timeout = time.Duration(sc.TimeoutSeconds) * time.Second
		}

		argsCopy := make([]string, len(sc.Args))
		copy(argsCopy, sc.Args)

		compiled[cleanSlug] = &compiledServer{
			slug:               cleanSlug,
			command:            cmd,
			args:               argsCopy,
			envHeaders:         reqHeaders,
			optionalEnvHeaders: optHeaders,
			timeout:            timeout,
		}
		names = append(names, cleanSlug)
	}
	sort.Strings(names)

	h := &Handler{
		servers:      compiled,
		serverNames:  names,
		idleTTL:      idleTTL,
		maxProcesses: maxProcesses,
		logger:       logger,
		pool:         make(map[string]*stdioProcess),
		stopCh:       make(chan struct{}),
	}

	h.reaperWg.Add(1)
	go h.reapLoop()

	return h, nil
}

// Close terminates all pooled stdio child processes and stops background eviction.
func (h *Handler) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	close(h.stopCh)
	procs := make([]*stdioProcess, 0, len(h.pool))
	for k, p := range h.pool {
		procs = append(procs, p)
		delete(h.pool, k)
	}
	h.mu.Unlock()

	h.reaperWg.Wait()
	for _, p := range procs {
		p.kill()
	}
	return nil
}

// ServeHTTP handles /health and POST /mcp/<slug> JSON-RPC 2.0 Streamable HTTP requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "servers": h.serverNames})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimPrefix(r.URL.Path, "/mcp/")
	srv, ok := h.servers[slug]
	if !ok {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if len(rawBody) > maxRequestBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if len(rawBody) == 0 {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(rawBody, &req); err != nil || strings.TrimSpace(req.Method) == "" {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}

	envPairs, poolKey, err := extractServerEnv(srv, r.Header)
	if err != nil {
		http.Error(w, "missing required credential header", http.StatusUnauthorized)
		return
	}

	switch req.Method {
	case "initialize":
		result, _ := json.Marshal(map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "agent-plane-stdio-" + srv.slug, "version": "1.0.0"},
		})
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  json.RawMessage(`{}`),
		})
	case "tools/list", "tools/call":
		h.forwardToChild(w, r.Context(), srv, poolKey, envPairs, req)
	default:
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		})
	}
}

func (h *Handler) forwardToChild(w http.ResponseWriter, ctx context.Context, srv *compiledServer, poolKey string, envPairs []string, req rpcRequest) {
	callCtx, cancel := context.WithTimeout(ctx, srv.timeout)
	defer cancel()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		proc, reused, err := h.acquireProcess(callCtx, srv, poolKey, envPairs)
		if err != nil {
			if errors.Is(err, errPoolExhausted) {
				http.Error(w, "stdio process pool exhausted", http.StatusServiceUnavailable)
				return
			}
			h.logger.Printf("stdio spawn error server=%s err=%v", srv.slug, err)
			writeRPC(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("stdio server unavailable: %v", err)},
			})
			return
		}

		resp, err := proc.call(callCtx, req.Method, req.Params)
		broken := err != nil && !errors.Is(err, context.Canceled)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			broken = true
		}
		h.releaseProcess(proc, broken)

		if err == nil {
			resp.JSONRPC = "2.0"
			resp.ID = req.ID
			writeRPC(w, resp)
			return
		}

		lastErr = err
		if !reused || callCtx.Err() != nil {
			break
		}
	}

	h.logger.Printf("stdio call error server=%s method=%s err=%v", srv.slug, req.Method, lastErr)
	writeRPC(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("stdio call failed: %v", lastErr)},
	})
}

func (h *Handler) acquireProcess(ctx context.Context, srv *compiledServer, poolKey string, envPairs []string) (*stdioProcess, bool, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, false, errors.New("handler closed")
	}
	if existing, ok := h.pool[poolKey]; ok {
		if !existing.isDead() {
			existing.inUse++
			existing.lastUsed = time.Now()
			h.mu.Unlock()
			return existing, true, nil
		}
		delete(h.pool, poolKey)
		go existing.kill()
	}

	if len(h.pool) >= h.maxProcesses {
		if !h.evictOneIdleLocked() {
			h.mu.Unlock()
			return nil, false, errPoolExhausted
		}
	}
	h.mu.Unlock()

	proc, err := spawnAndHandshake(ctx, srv, poolKey, envPairs)
	if err != nil {
		return nil, false, err
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		proc.kill()
		return nil, false, errors.New("handler closed")
	}
	if existing, ok := h.pool[poolKey]; ok && !existing.isDead() {
		existing.inUse++
		existing.lastUsed = time.Now()
		h.mu.Unlock()
		proc.kill()
		return existing, true, nil
	}
	if len(h.pool) >= h.maxProcesses {
		if !h.evictOneIdleLocked() {
			h.mu.Unlock()
			proc.kill()
			return nil, false, errPoolExhausted
		}
	}
	proc.inUse = 1
	proc.lastUsed = time.Now()
	h.pool[poolKey] = proc
	h.mu.Unlock()
	return proc, false, nil
}

func (h *Handler) releaseProcess(proc *stdioProcess, broken bool) {
	var toKill *stdioProcess
	h.mu.Lock()
	proc.inUse--
	proc.lastUsed = time.Now()
	if broken || proc.isDead() {
		proc.dead = true
		if cur, ok := h.pool[proc.key]; ok && cur == proc {
			delete(h.pool, proc.key)
		}
		if proc.inUse <= 0 {
			toKill = proc
		}
	}
	h.mu.Unlock()

	if toKill != nil {
		toKill.kill()
	}
}

func (h *Handler) evictOneIdleLocked() bool {
	var oldestKey string
	var oldestProc *stdioProcess
	for k, p := range h.pool {
		if p.inUse > 0 {
			continue
		}
		if oldestProc == nil || p.lastUsed.Before(oldestProc.lastUsed) {
			oldestKey = k
			oldestProc = p
		}
	}
	if oldestProc == nil {
		return false
	}
	delete(h.pool, oldestKey)
	go oldestProc.kill()
	return true
}

func (h *Handler) reapLoop() {
	defer h.reaperWg.Done()
	interval := h.idleTTL / 2
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.evictExpired()
		}
	}
}

func (h *Handler) evictExpired() {
	now := time.Now()
	var expired []*stdioProcess

	h.mu.Lock()
	for k, p := range h.pool {
		if p.inUse == 0 && (p.isDead() || now.Sub(p.lastUsed) >= h.idleTTL) {
			delete(h.pool, k)
			expired = append(expired, p)
		}
	}
	h.mu.Unlock()

	for _, p := range expired {
		p.kill()
	}
}

func extractServerEnv(srv *compiledServer, hdrs http.Header) ([]string, string, error) {
	envMap := make(map[string]string, len(srv.envHeaders)+len(srv.optionalEnvHeaders))
	for envName, hdrName := range srv.envHeaders {
		val := strings.TrimSpace(hdrs.Get(hdrName))
		if val == "" {
			return nil, "", fmt.Errorf("missing required header for %s", envName)
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, "", fmt.Errorf("invalid header value for %s", envName)
		}
		envMap[envName] = val
	}
	for envName, hdrName := range srv.optionalEnvHeaders {
		val := strings.TrimSpace(hdrs.Get(hdrName))
		if val == "" {
			continue
		}
		if strings.ContainsRune(val, '\x00') {
			return nil, "", fmt.Errorf("invalid optional header value for %s", envName)
		}
		envMap[envName] = val
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	hasher := sha256.New()
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pair := k + "=" + envMap[k]
		pairs = append(pairs, pair)
		_, _ = hasher.Write([]byte(pair))
		_, _ = hasher.Write([]byte{0})
	}
	poolKey := srv.slug + "\x00" + hex.EncodeToString(hasher.Sum(nil))
	return pairs, poolKey, nil
}

func buildChildEnv(extraPairs []string) []string {
	pathVal := strings.TrimSpace(os.Getenv("PATH"))
	if pathVal == "" {
		pathVal = defaultCleanPath
	}
	env := make([]string, 0, 4+len(extraPairs))
	env = append(env,
		"PATH="+pathVal,
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"SSL_CERT_FILE="+defaultSSLCertFile,
	)
	env = append(env, extraPairs...)
	return env
}

func spawnAndHandshake(ctx context.Context, srv *compiledServer, poolKey string, envPairs []string) (*stdioProcess, error) {
	cmd := exec.Command(srv.command, srv.args...)
	cmd.Env = buildChildEnv(envPairs)
	cmd.Stderr = io.Discard

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("creating stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("creating stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("starting stdio server: %w", err)
	}

	proc := &stdioProcess{
		key:     poolKey,
		slug:    srv.slug,
		cmd:     cmd,
		stdin:   stdin,
		done:    make(chan struct{}),
		pending: make(map[int64]chan rpcResponse),
	}

	go proc.readLoop(stdout)

	initParams, _ := json.Marshal(map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "agent-plane-stdio", "version": "1.0.0"},
	})
	resp, err := proc.call(ctx, "initialize", initParams)
	if err != nil {
		proc.kill()
		return nil, fmt.Errorf("stdio initialize failed: %w", err)
	}
	if resp.Error != nil {
		proc.kill()
		return nil, fmt.Errorf("stdio initialize error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	if err := proc.notify("notifications/initialized", nil); err != nil {
		proc.kill()
		return nil, fmt.Errorf("stdio initialized notification failed: %w", err)
	}

	return proc, nil
}

func (p *stdioProcess) readLoop(stdout io.ReadCloser) {
	defer func() {
		_ = stdout.Close()
		p.waitErr = p.cmd.Wait()
		p.pendingMu.Lock()
		for id, ch := range p.pending {
			close(ch)
			delete(p.pending, id)
		}
		p.pendingMu.Unlock()
		close(p.done)
	}()

	reader := bufio.NewReaderSize(stdout, 64*1024)
	for {
		line, err := readBoundedLine(reader, maxStdoutLineBytes)
		if err != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var resp rpcResponse
		if json.Unmarshal([]byte(trimmed), &resp) != nil {
			continue
		}
		id, ok := parseIntID(resp.ID)
		if !ok {
			continue
		}
		p.pendingMu.Lock()
		ch, exists := p.pending[id]
		if exists {
			delete(p.pending, id)
		}
		p.pendingMu.Unlock()
		if exists {
			ch <- resp
			close(ch)
		}
	}
}

func (p *stdioProcess) call(ctx context.Context, method string, params json.RawMessage) (rpcResponse, error) {
	p.callMu.Lock()
	defer p.callMu.Unlock()

	select {
	case <-p.done:
		return rpcResponse{}, errors.New("stdio process exited")
	default:
	}

	id := p.nextID.Add(1)
	ch := make(chan rpcResponse, 1)

	p.pendingMu.Lock()
	select {
	case <-p.done:
		p.pendingMu.Unlock()
		return rpcResponse{}, errors.New("stdio process exited")
	default:
	}
	p.pending[id] = ch
	p.pendingMu.Unlock()

	msg := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if len(params) > 0 && string(params) != "null" {
		msg["params"] = json.RawMessage(params)
	}
	encoded, err := json.Marshal(msg)
	if err != nil {
		p.removePending(id)
		return rpcResponse{}, err
	}
	encoded = append(encoded, '\n')

	if _, err := p.stdin.Write(encoded); err != nil {
		p.removePending(id)
		return rpcResponse{}, fmt.Errorf("writing to stdio stdin: %w", err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return rpcResponse{}, errors.New("stdio process exited before responding")
		}
		return resp, nil
	case <-p.done:
		p.removePending(id)
		return rpcResponse{}, errors.New("stdio process exited before responding")
	case <-ctx.Done():
		p.removePending(id)
		return rpcResponse{}, ctx.Err()
	}
}

func (p *stdioProcess) notify(method string, params json.RawMessage) error {
	p.callMu.Lock()
	defer p.callMu.Unlock()

	msg := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if len(params) > 0 && string(params) != "null" {
		msg["params"] = json.RawMessage(params)
	}
	encoded, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_, err = p.stdin.Write(encoded)
	return err
}

func (p *stdioProcess) removePending(id int64) {
	p.pendingMu.Lock()
	delete(p.pending, id)
	p.pendingMu.Unlock()
}

func (p *stdioProcess) isDead() bool {
	if p.dead {
		return true
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *stdioProcess) kill() {
	_ = p.stdin.Close()
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	<-p.done
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var b strings.Builder
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if err == io.EOF && b.Len() > 0 {
				return b.String(), nil
			}
			return "", err
		}
		if b.Len()+len(chunk) > maxBytes {
			return "", errors.New("stdio response line exceeds maximum size")
		}
		b.Write(chunk)
		if !isPrefix {
			return b.String(), nil
		}
	}
}

func parseIntID(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var id int64
	if err := json.Unmarshal(raw, &id); err == nil {
		return id, true
	}
	return 0, false
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
