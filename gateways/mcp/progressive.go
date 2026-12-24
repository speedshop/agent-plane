package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	searchToolsName   = "search_tools"
	describeToolName  = "describe_tool"
	callToolName      = "call_tool"
	defaultCacheTTL   = 60 * time.Second
	maxToolCacheItems = 256
	defaultSearchMax  = 20
	maxSearchLimit    = 50
)

type cachedTool struct {
	Name        string
	Description string
	Raw         json.RawMessage
}

type toolCacheEntry struct {
	tools     []cachedTool
	fetchedAt time.Time
}

type toolCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]toolCacheEntry
	order   []string
}

func newToolCache(ttl time.Duration) *toolCache {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	return &toolCache{
		ttl:     ttl,
		entries: make(map[string]toolCacheEntry),
	}
}

func (c *toolCache) Get(key string) ([]cachedTool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if time.Since(entry.fetchedAt) > c.ttl {
		delete(c.entries, key)
		c.order = removeString(c.order, key)
		return nil, false
	}
	return entry.tools, true
}

func (c *toolCache) Set(key string, tools []cachedTool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists {
		c.order = append(c.order, key)
	}
	c.entries[key] = toolCacheEntry{
		tools:     tools,
		fetchedAt: time.Now(),
	}
	for len(c.order) > maxToolCacheItems {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
}

func progressiveMetaTools() []map[string]any {
	return []map[string]any{
		{
			"name":        searchToolsName,
			"description": "Search available tools on this MCP server by keyword and return compact names and 1-line summaries.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{
						"type":        "string",
						"description": "Case-insensitive keyword(s) to match against tool names and descriptions. Omit or leave empty to list tools.",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum number of matching tools to return (default 20, max 50).",
						"minimum":     1,
						"maximum":     maxSearchLimit,
					},
				},
			},
		},
		{
			"name":        describeToolName,
			"description": "Return the full description and JSON inputSchema for a single permitted tool on this MCP server.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "Exact name of the tool to describe.",
					},
				},
				"required": []string{"name"},
			},
		},
		{
			"name":        callToolName,
			"description": "Invoke a permitted upstream tool on this MCP server by name with its JSON arguments.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "Exact upstream tool name to invoke.",
					},
					"arguments": map[string]any{
						"type":        "object",
						"description": "Arguments object matching the tool's inputSchema.",
					},
				},
				"required": []string{"name"},
			},
		},
		readToolOutputDefinition(),
	}
}

type brokerAuthDecision struct {
	Authorized     bool     `json:"authorized"`
	SessionID      string   `json:"session_id"`
	Exposure       string   `json:"exposure"`
	AllowedTools   []string `json:"allowed_tools"`
	ForbiddenTools []string `json:"forbidden_tools"`
}

func (h *handler) authorizeToolkit(r *http.Request, toolkit, method, callerToken, exchangedToken string) (brokerAuthDecision, int, error) {
	reqBody := map[string]any{
		"server": toolkit,
		"method": method,
	}
	if strings.HasPrefix(callerToken, mcpTokenPrefix) {
		reqBody["mcp_token"] = callerToken
	}
	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return brokerAuthDecision{}, http.StatusBadGateway, err
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.brokerAuthorizeEndpoint, bytes.NewReader(encoded))
	if err != nil {
		return brokerAuthDecision{}, http.StatusBadGateway, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+exchangedToken)

	resp, err := h.brokerClient.Do(req)
	if err != nil {
		return brokerAuthDecision{}, http.StatusBadGateway, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespLen+1))
	if err != nil || len(body) > maxBrokerRespLen {
		return brokerAuthDecision{}, http.StatusBadGateway, fmt.Errorf("broker authorize read error")
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return brokerAuthDecision{}, http.StatusForbidden, fmt.Errorf("broker refused")
	}
	if resp.StatusCode != http.StatusOK {
		return brokerAuthDecision{}, http.StatusBadGateway, fmt.Errorf("broker status %d", resp.StatusCode)
	}

	var decision brokerAuthDecision
	if err := json.Unmarshal(body, &decision); err != nil || !decision.Authorized {
		return brokerAuthDecision{}, http.StatusForbidden, fmt.Errorf("invalid authorize response")
	}
	if decision.Exposure == "" {
		decision.Exposure = "progressive"
	}
	return decision, http.StatusOK, nil
}

func (h *handler) fetchUpstreamTools(r *http.Request, sessionKey, toolkit, callerToken, exchangedToken string, meta protocolMeta) ([]cachedTool, int, error) {
	cacheKey := sessionKey + ":" + toolkit
	if tools, ok := h.toolCache.Get(cacheKey); ok {
		return tools, http.StatusOK, nil
	}

	listReq := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
	if meta.Version != "" {
		listReq["params"] = map[string]any{"_meta": meta}
	}
	listReqPayload, err := json.Marshal(listReq)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	proxyReq, err := h.buildProxyRequest(r, listReqPayload, toolkit, callerToken, exchangedToken, false)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	resp, err := h.brokerClient.Do(proxyReq)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, http.StatusForbidden, fmt.Errorf("broker refused tools/list")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream tools/list status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxToolsListLen+1))
	if err != nil || len(body) > maxToolsListLen {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream tools/list read error")
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	var tools []cachedTool
	if strings.Contains(contentType, "text/event-stream") {
		tools, err = parseToolsListSSE(body)
	} else {
		tools, err = parseToolsListJSON(body)
	}
	if err != nil {
		return nil, http.StatusBadGateway, err
	}

	h.toolCache.Set(cacheKey, tools)
	return tools, http.StatusOK, nil
}

func parseToolsListJSON(raw []byte) ([]cachedTool, error) {
	var parsed struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]cachedTool, 0, len(parsed.Result.Tools))
	for _, toolRaw := range parsed.Result.Tools {
		var meta struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(toolRaw, &meta); err != nil || strings.TrimSpace(meta.Name) == "" {
			continue
		}
		out = append(out, cachedTool{
			Name:        meta.Name,
			Description: meta.Description,
			Raw:         toolRaw,
		})
	}
	return out, nil
}

func parseToolsListSSE(raw []byte) ([]cachedTool, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64<<10), maxToolsListLen)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				tools, err := parseToolsListJSON([]byte(payload))
				if err == nil {
					return tools, nil
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no tools/list payload in SSE stream")
}

func (h *handler) handleSearchTools(w http.ResponseWriter, r *http.Request, env rpcEnvelope, call toolCallParams, sessionKey, toolkit, callerToken, exchangedToken string) {
	decision, status, err := h.authorizeToolkit(r, toolkit, "tools/list", callerToken, exchangedToken)
	if err != nil {
		http.Error(w, strings.ToLower(http.StatusText(status)), status)
		return
	}

	var args struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if len(call.Arguments) > 0 {
		_ = json.Unmarshal(call.Arguments, &args)
	}
	limit := args.Limit
	if limit <= 0 {
		limit = defaultSearchMax
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}

	upstreamTools, status, err := h.fetchUpstreamTools(r, sessionKey, toolkit, callerToken, exchangedToken, call.Meta)
	if err != nil {
		http.Error(w, strings.ToLower(http.StatusText(status)), status)
		return
	}

	tokens := strings.Fields(strings.ToLower(strings.TrimSpace(args.Query)))
	var permittedCount int
	var matched []cachedTool
	for _, t := range upstreamTools {
		if !isToolPermitted(t.Name, decision.AllowedTools, decision.ForbiddenTools) {
			continue
		}
		permittedCount++
		if matchesSearchTokens(t.Name, t.Description, tokens) {
			matched = append(matched, t)
		}
	}

	shown := matched
	if len(shown) > limit {
		shown = shown[:limit]
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Toolkit %q: %d matching tool(s) (showing %d of %d permitted).\n", toolkit, len(matched), len(shown), permittedCount)
	for _, t := range shown {
		summary := oneLineSummary(t.Description, 140)
		if summary != "" {
			fmt.Fprintf(&sb, "- %s: %s\n", t.Name, summary)
		} else {
			fmt.Fprintf(&sb, "- %s\n", t.Name)
		}
	}
	sb.WriteString("Use describe_tool(name) for full inputSchema and call_tool(name, arguments) to invoke.")

	writeMCPToolResult(w, env.ID, sb.String(), false)
}

func (h *handler) handleDescribeTool(w http.ResponseWriter, r *http.Request, env rpcEnvelope, call toolCallParams, sessionKey, toolkit, callerToken, exchangedToken string) {
	decision, status, err := h.authorizeToolkit(r, toolkit, "tools/list", callerToken, exchangedToken)
	if err != nil {
		http.Error(w, strings.ToLower(http.StatusText(status)), status)
		return
	}

	var args struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(call.Arguments, &args); err != nil || strings.TrimSpace(args.Name) == "" {
		writeMCPToolResult(w, env.ID, "name is required", true)
		return
	}
	name := strings.TrimSpace(args.Name)
	if !isToolPermitted(name, decision.AllowedTools, decision.ForbiddenTools) {
		writeMCPToolResult(w, env.ID, fmt.Sprintf("tool not found or not permitted: %s", name), true)
		return
	}

	upstreamTools, status, err := h.fetchUpstreamTools(r, sessionKey, toolkit, callerToken, exchangedToken, call.Meta)
	if err != nil {
		http.Error(w, strings.ToLower(http.StatusText(status)), status)
		return
	}

	for _, t := range upstreamTools {
		if t.Name == name {
			writeMCPToolResult(w, env.ID, string(t.Raw), false)
			return
		}
	}
	writeMCPToolResult(w, env.ID, fmt.Sprintf("tool not found or not permitted: %s", name), true)
}

func unwrapCallTool(env rpcEnvelope, call toolCallParams) ([]byte, string, error) {
	var args struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(call.Arguments, &args); err != nil {
		return nil, "", fmt.Errorf("invalid call_tool arguments")
	}
	innerName := strings.TrimSpace(args.Name)
	if innerName == "" {
		return nil, "", fmt.Errorf("call_tool requires non-empty name")
	}
	if innerName == searchToolsName || innerName == describeToolName || innerName == callToolName || innerName == readToolOutputName {
		return nil, "", fmt.Errorf("cannot invoke gateway meta-tool %q via call_tool", innerName)
	}

	innerArgs := args.Arguments
	if len(bytes.TrimSpace(innerArgs)) == 0 || bytes.Equal(bytes.TrimSpace(innerArgs), []byte("null")) {
		innerArgs = json.RawMessage(`{}`)
	}

	rewritten := map[string]any{
		"jsonrpc": "2.0",
		"method":  "tools/call",
		"params":  toolCallParams{Name: innerName, Arguments: innerArgs, Meta: call.Meta},
	}
	if len(env.ID) > 0 {
		rewritten["id"] = env.ID
	}
	encoded, err := json.Marshal(rewritten)
	if err != nil {
		return nil, "", err
	}
	return encoded, innerName, nil
}

func matchesSearchTokens(name, desc string, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	haystack := strings.ToLower(name + " " + desc)
	for _, tok := range tokens {
		if !strings.Contains(haystack, tok) {
			return false
		}
	}
	return true
}

func oneLineSummary(desc string, maxLen int) string {
	s := strings.Join(strings.Fields(desc), " ")
	if len(s) <= maxLen {
		return s
	}
	return truncateUTF8(s, maxLen-3) + "..."
}

func writeJSONRPCResponse(w http.ResponseWriter, id json.RawMessage, result any) {
	resp := map[string]any{
		"jsonrpc": "2.0",
		"result":  result,
	}
	if len(id) > 0 {
		resp["id"] = id
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

func writeMCPToolResult(w http.ResponseWriter, id json.RawMessage, text string, isError bool) {
	res := map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	}
	if isError {
		res["isError"] = true
	}
	writeJSONRPCResponse(w, id, res)
}
