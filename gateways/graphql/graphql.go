package graphql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

const (
	protocolVersion   = "2025-03-26"
	maxRequestBytes   = 4 << 20
	maxResponseBytes  = 4 << 20
	defaultTimeout    = 30 * time.Second
	defaultSchemaTTL  = 600 * time.Second
	defaultMaxCache   = 64
	introspectionBody = `query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          defaultValue
          type { ...TypeRef }
        }
        type { ...TypeRef }
      }
      inputFields {
        name
        description
        defaultValue
        type { ...TypeRef }
      }
      enumValues(includeDeprecated: true) {
        name
      }
    }
  }
}
fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
  }
}`
)

var skipForwardHeaders = map[string]struct{}{
	"Accept":            {},
	"Accept-Encoding":   {},
	"Connection":        {},
	"Content-Length":    {},
	"Content-Type":      {},
	"Host":              {},
	"Keep-Alive":        {},
	"Mcp-Session-Id":    {},
	"Proxy-Connection":  {},
	"Te":                {},
	"Trailers":          {},
	"Transfer-Encoding": {},
	"Upgrade":           {},
	"User-Agent":        {},
}

// EndpointConfig describes one upstream GraphQL endpoint exposed over Streamable HTTP MCP.
type EndpointConfig struct {
	URL              string `json:"url"`
	TimeoutSeconds   int    `json:"timeout_seconds,omitempty"`
	SchemaTTLSeconds int    `json:"schema_ttl_seconds,omitempty"`
}

// FileConfig is the JSON configuration file loaded by Run.
type FileConfig struct {
	Endpoints map[string]EndpointConfig `json:"endpoints"`
}

// Config configures the stateless GraphQL-to-MCP HTTP handler.
type Config struct {
	Endpoints      map[string]EndpointConfig
	UpstreamClient *http.Client
	MaxCacheSize   int
	Logger         *log.Logger
}

type handler struct {
	endpoints     map[string]*compiledEndpoint
	endpointNames []string
	client        *http.Client
	maxCacheSize  int
	logger        *log.Logger

	cacheMu sync.Mutex
	cache   map[string]*cachedSchema
}

type compiledEndpoint struct {
	slug      string
	url       string
	timeout   time.Duration
	schemaTTL time.Duration
}

type cachedSchema struct {
	fetchedAt time.Time
	tools     []mcpTool
	byName    map[string]compiledField
}

type compiledField struct {
	toolName    string
	opKind      string
	fieldName   string
	needsSelect bool
	args        []compiledArg
	argsByName  map[string]compiledArg
}

type compiledArg struct {
	name     string
	gqlType  string
	required bool
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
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
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type introspectionResponse struct {
	Data   *introspectionData `json:"data"`
	Errors []any              `json:"errors"`
}

type introspectionData struct {
	Schema *gqlSchema `json:"__schema"`
}

type gqlSchema struct {
	QueryType    *gqlNamedRef `json:"queryType"`
	MutationType *gqlNamedRef `json:"mutationType"`
	Types        []gqlType    `json:"types"`
}

type gqlNamedRef struct {
	Name string `json:"name"`
}

type gqlType struct {
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Fields      []gqlField     `json:"fields"`
	InputFields []gqlInputVal  `json:"inputFields"`
	EnumValues  []gqlEnumValue `json:"enumValues"`
}

type gqlField struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Args        []gqlInputVal `json:"args"`
	Type        *gqlTypeRef   `json:"type"`
}

type gqlInputVal struct {
	Name         string      `json:"name"`
	Description  string      `json:"description"`
	DefaultValue *string     `json:"defaultValue"`
	Type         *gqlTypeRef `json:"type"`
}

type gqlEnumValue struct {
	Name string `json:"name"`
}

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   string      `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

// NewHandler validates the configured GraphQL endpoints and returns a stateless Streamable HTTP MCP handler.
func NewHandler(cfg Config) (http.Handler, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("at least one GraphQL endpoint is required")
	}

	client := cfg.UpstreamClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				Proxy:                 nil,
				ResponseHeaderTimeout: defaultTimeout,
			},
			CheckRedirect: gwhttp.NoRedirect,
		}
	}

	maxCache := cfg.MaxCacheSize
	if maxCache <= 0 {
		maxCache = defaultMaxCache
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	endpoints := make(map[string]*compiledEndpoint, len(cfg.Endpoints))
	names := make([]string, 0, len(cfg.Endpoints))
	for slug, ep := range cfg.Endpoints {
		cleanSlug := strings.TrimSpace(slug)
		if cleanSlug == "" || strings.ContainsAny(cleanSlug, "/\\ \t\r\n") {
			return nil, fmt.Errorf("invalid endpoint slug %q", slug)
		}
		rawURL := strings.TrimSpace(ep.URL)
		parsed, err := url.Parse(rawURL)
		if err != nil || !isAllowedBaseURL(parsed) {
			return nil, fmt.Errorf("endpoint %q: url %q must be an HTTPS or loopback HTTP URL", cleanSlug, rawURL)
		}

		timeout := defaultTimeout
		if ep.TimeoutSeconds > 0 {
			timeout = time.Duration(ep.TimeoutSeconds) * time.Second
		}
		schemaTTL := defaultSchemaTTL
		if ep.SchemaTTLSeconds > 0 {
			schemaTTL = time.Duration(ep.SchemaTTLSeconds) * time.Second
		}

		endpoints[cleanSlug] = &compiledEndpoint{
			slug:      cleanSlug,
			url:       parsed.String(),
			timeout:   timeout,
			schemaTTL: schemaTTL,
		}
		names = append(names, cleanSlug)
	}
	sort.Strings(names)

	return &handler{
		endpoints:     endpoints,
		endpointNames: names,
		client:        client,
		maxCacheSize:  maxCache,
		logger:        logger,
		cache:         make(map[string]*cachedSchema),
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "endpoints": h.endpointNames})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimPrefix(r.URL.Path, "/mcp/")
	ep, ok := h.endpoints[slug]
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

	switch req.Method {
	case "initialize":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "agent-plane-graphql-" + ep.slug, "version": "1.0.0"},
			},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "tools/list":
		h.handleToolsList(w, r, ep, req)
	case "tools/call":
		h.handleToolCall(w, r, ep, req)
	default:
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		})
	}
}

func (h *handler) handleToolsList(w http.ResponseWriter, r *http.Request, ep *compiledEndpoint, req rpcRequest) {
	schema, err := h.getSchema(r.Context(), ep, r.Header)
	if err != nil {
		h.logger.Printf("graphql introspection error endpoint=%s err=%v", ep.slug, err)
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("GraphQL introspection failed: %v", err)},
		})
		return
	}
	writeRPC(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result:  map[string]any{"tools": schema.tools},
	})
}

func (h *handler) handleToolCall(w http.ResponseWriter, r *http.Request, ep *compiledEndpoint, req rpcRequest) {
	var params callParams
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "invalid tool call params"},
		})
		return
	}

	schema, err := h.getSchema(r.Context(), ep, r.Header)
	if err != nil {
		h.logger.Printf("graphql introspection error endpoint=%s err=%v", ep.slug, err)
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32603, Message: fmt.Sprintf("GraphQL introspection failed: %v", err)},
		})
		return
	}

	field, ok := schema.byName[params.Name]
	if !ok {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)},
		})
		return
	}

	queryStr, variables, err := buildOperation(field, params.Arguments)
	if err != nil {
		writeToolError(w, req.ID, err.Error())
		return
	}

	payload := map[string]any{
		"query": queryStr,
	}
	if len(variables) > 0 {
		payload["variables"] = variables
	}

	statusCode, respBody, err := h.executeGraphQL(r.Context(), ep, r.Header, payload)
	if err != nil {
		h.logger.Printf("graphql upstream error endpoint=%s tool=%s err=%v", ep.slug, field.toolName, err)
		writeToolError(w, req.ID, fmt.Sprintf("upstream request failed: %v", err))
		return
	}

	isErr := statusCode >= 400
	if !isErr {
		var parsed map[string]any
		if json.Unmarshal(respBody, &parsed) == nil {
			if errs, hasErrors := parsed["errors"].([]any); hasErrors && len(errs) > 0 {
				if data, hasData := parsed["data"]; !hasData || data == nil {
					isErr = true
				}
			}
		}
	}

	writeRPC(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"isError": isErr,
			"content": []map[string]any{
				{"type": "text", "text": string(respBody)},
			},
		},
	})
}

func (h *handler) getSchema(ctx context.Context, ep *compiledEndpoint, incoming http.Header) (*cachedSchema, error) {
	cacheKey := ep.slug + "\x00" + hashForwardedHeaders(incoming)

	h.cacheMu.Lock()
	if entry, ok := h.cache[cacheKey]; ok && time.Since(entry.fetchedAt) < ep.schemaTTL {
		h.cacheMu.Unlock()
		return entry, nil
	}
	h.cacheMu.Unlock()

	statusCode, rawBody, err := h.executeGraphQL(ctx, ep, incoming, map[string]any{
		"query": introspectionBody,
	})
	if err != nil {
		return nil, err
	}
	if statusCode >= 400 {
		return nil, fmt.Errorf("upstream returned HTTP %d", statusCode)
	}

	var parsed introspectionResponse
	if err := json.Unmarshal(rawBody, &parsed); err != nil {
		return nil, fmt.Errorf("decoding introspection response: %w", err)
	}
	if parsed.Data == nil || parsed.Data.Schema == nil {
		return nil, errors.New("introspection response missing __schema")
	}

	compiled, err := compileSchema(parsed.Data.Schema)
	if err != nil {
		return nil, err
	}
	compiled.fetchedAt = time.Now()

	h.cacheMu.Lock()
	if len(h.cache) >= h.maxCacheSize {
		h.evictCacheLocked(ep.schemaTTL)
	}
	h.cache[cacheKey] = compiled
	h.cacheMu.Unlock()

	return compiled, nil
}

func (h *handler) evictCacheLocked(ttl time.Duration) {
	now := time.Now()
	for k, v := range h.cache {
		if now.Sub(v.fetchedAt) >= ttl {
			delete(h.cache, k)
		}
	}
	if len(h.cache) < h.maxCacheSize {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, v := range h.cache {
		if oldestKey == "" || v.fetchedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.fetchedAt
		}
	}
	if oldestKey != "" {
		delete(h.cache, oldestKey)
	}
}

func (h *handler) executeGraphQL(ctx context.Context, ep *compiledEndpoint, incoming http.Header, bodyObj map[string]any) (int, []byte, error) {
	callCtx, cancel := context.WithTimeout(ctx, ep.timeout)
	defer cancel()

	encoded, err := json.Marshal(bodyObj)
	if err != nil {
		return 0, nil, fmt.Errorf("encoding GraphQL request: %w", err)
	}

	upstreamReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, ep.url, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, fmt.Errorf("building upstream request: %w", err)
	}
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("Accept", "application/json")
	copyForwardedHeaders(upstreamReq.Header, incoming)

	resp, err := h.client.Do(upstreamReq)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, fmt.Errorf("reading upstream response: %w", err)
	}
	if len(respBody) > maxResponseBytes {
		respBody = respBody[:maxResponseBytes]
	}
	return resp.StatusCode, respBody, nil
}

func compileSchema(schema *gqlSchema) (*cachedSchema, error) {
	typesByName := make(map[string]gqlType, len(schema.Types))
	for _, t := range schema.Types {
		if t.Name != "" {
			typesByName[t.Name] = t
		}
	}

	tools := make([]mcpTool, 0)
	byName := make(map[string]compiledField)

	addRootFields := func(opKind string, rootRef *gqlNamedRef) {
		if rootRef == nil || rootRef.Name == "" {
			return
		}
		rootType, ok := typesByName[rootRef.Name]
		if !ok {
			return
		}
		for _, field := range rootType.Fields {
			if field.Name == "" || strings.HasPrefix(field.Name, "__") {
				continue
			}
			toolName := opKind + "." + field.Name
			props := make(map[string]any, len(field.Args)+1)
			required := make([]string, 0)
			compiledArgs := make([]compiledArg, 0, len(field.Args))
			argsByName := make(map[string]compiledArg, len(field.Args))

			for _, arg := range field.Args {
				if arg.Name == "" {
					continue
				}
				isRequired := arg.Type != nil && arg.Type.Kind == "NON_NULL" && arg.DefaultValue == nil
				argSchema := gqlTypeToJSONSchema(arg.Type, typesByName, 0)
				if desc := strings.TrimSpace(arg.Description); desc != "" {
					argSchema["description"] = desc
				}
				props[arg.Name] = argSchema
				if isRequired {
					required = append(required, arg.Name)
				}
				ca := compiledArg{
					name:     arg.Name,
					gqlType:  formatGQLType(arg.Type),
					required: isRequired,
				}
				compiledArgs = append(compiledArgs, ca)
				argsByName[arg.Name] = ca
			}

			retKind, retName := unwrapNamedType(field.Type)
			needsSelect := retKind == "OBJECT" || retKind == "INTERFACE" || retKind == "UNION"
			if needsSelect {
				selectDesc := "GraphQL selection set for the returned object (defaults to \"__typename\" if omitted)"
				if retName != "" {
					selectDesc = fmt.Sprintf("GraphQL selection set for the returned %s (defaults to \"__typename\" if omitted)", retName)
				}
				props["select"] = map[string]any{
					"type":        "string",
					"description": selectDesc,
				}
			}

			inputSchema := map[string]any{
				"type":       "object",
				"properties": props,
			}
			if len(required) > 0 {
				sort.Strings(required)
				inputSchema["required"] = required
			}

			cf := compiledField{
				toolName:    toolName,
				opKind:      opKind,
				fieldName:   field.Name,
				needsSelect: needsSelect,
				args:        compiledArgs,
				argsByName:  argsByName,
			}
			byName[toolName] = cf
			tools = append(tools, mcpTool{
				Name:        toolName,
				Description: strings.TrimSpace(field.Description),
				InputSchema: inputSchema,
			})
		}
	}

	addRootFields("query", schema.QueryType)
	addRootFields("mutation", schema.MutationType)

	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return &cachedSchema{
		tools:  tools,
		byName: byName,
	}, nil
}

func buildOperation(field compiledField, args map[string]any) (string, map[string]any, error) {
	var varDecls []string
	var fieldArgs []string
	variables := make(map[string]any)

	for k := range args {
		if k == "select" {
			continue
		}
		if _, exists := field.argsByName[k]; !exists {
			return "", nil, fmt.Errorf("unknown argument %q for tool %s", k, field.toolName)
		}
	}

	for _, a := range field.args {
		val, provided := args[a.name]
		if !provided || val == nil {
			if a.required {
				return "", nil, fmt.Errorf("missing required argument %q", a.name)
			}
			continue
		}
		if a.gqlType == "" {
			return "", nil, fmt.Errorf("argument %q has unknown GraphQL type", a.name)
		}
		varDecls = append(varDecls, fmt.Sprintf("$%s: %s", a.name, a.gqlType))
		fieldArgs = append(fieldArgs, fmt.Sprintf("%s: $%s", a.name, a.name))
		variables[a.name] = val
	}

	var selectBlock string
	rawSelect, hasSelect := args["select"]
	if field.needsSelect {
		sel := "__typename"
		if hasSelect && rawSelect != nil {
			s, ok := rawSelect.(string)
			if !ok {
				return "", nil, errors.New("select argument must be a string")
			}
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				sel = trimmed
			}
		}
		cleanSel, err := validateSelectionSet(sel)
		if err != nil {
			return "", nil, err
		}
		selectBlock = " { " + cleanSel + " }"
	} else if hasSelect && rawSelect != nil {
		if s, ok := rawSelect.(string); !ok || strings.TrimSpace(s) != "" {
			return "", nil, fmt.Errorf("tool %s returns a scalar/enum and does not accept a select argument", field.toolName)
		}
	}

	var opHeader string
	if len(varDecls) > 0 {
		opHeader = fmt.Sprintf("%s(%s)", field.opKind, strings.Join(varDecls, ", "))
	} else {
		opHeader = field.opKind
	}

	var fieldCall string
	if len(fieldArgs) > 0 {
		fieldCall = fmt.Sprintf("%s(%s)", field.fieldName, strings.Join(fieldArgs, ", "))
	} else {
		fieldCall = field.fieldName
	}

	query := fmt.Sprintf("%s { %s%s }", opHeader, fieldCall, selectBlock)
	return query, variables, nil
}

func validateSelectionSet(raw string) (string, error) {
	sel := strings.TrimSpace(raw)
	if sel == "" {
		return "", errors.New("select must not be empty")
	}

	if unwrapped, ok := unwrapOuterBraces(sel); ok {
		sel = strings.TrimSpace(unwrapped)
		if sel == "" {
			return "", errors.New("select must not be empty")
		}
	}

	depth := 0
	inString := false
	inBlockString := false
	inComment := false

	for i := 0; i < len(sel); i++ {
		ch := sel[i]
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			continue
		}
		if inBlockString {
			if ch == '"' && i+2 < len(sel) && sel[i+1] == '"' && sel[i+2] == '"' {
				inBlockString = false
				i += 2
			}
			continue
		}
		if inString {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '\n' || ch == '\r' {
				return "", errors.New("invalid select: unclosed string literal")
			}
			if ch == '"' {
				inString = false
			}
			continue
		}

		switch ch {
		case '#':
			inComment = true
		case '"':
			if i+2 < len(sel) && sel[i+1] == '"' && sel[i+2] == '"' {
				inBlockString = true
				i += 2
			} else {
				inString = true
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return "", errors.New("invalid select: unbalanced closing brace")
			}
		}
	}

	if inString || inBlockString {
		return "", errors.New("invalid select: unclosed string literal")
	}
	if depth != 0 {
		return "", errors.New("invalid select: unbalanced braces")
	}
	return sel, nil
}

func unwrapOuterBraces(sel string) (string, bool) {
	if !strings.HasPrefix(sel, "{") || !strings.HasSuffix(sel, "}") {
		return sel, false
	}
	depth := 0
	inString := false
	inBlockString := false
	inComment := false
	for i := 0; i < len(sel); i++ {
		ch := sel[i]
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			continue
		}
		if inBlockString {
			if ch == '"' && i+2 < len(sel) && sel[i+1] == '"' && sel[i+2] == '"' {
				inBlockString = false
				i += 2
			}
			continue
		}
		if inString {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '#':
			inComment = true
		case '"':
			if i+2 < len(sel) && sel[i+1] == '"' && sel[i+2] == '"' {
				inBlockString = true
				i += 2
			} else {
				inString = true
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 && i < len(sel)-1 {
				return sel, false
			}
		}
	}
	if depth != 0 {
		return sel, false
	}
	return sel[1 : len(sel)-1], true
}

func formatGQLType(ref *gqlTypeRef) string {
	if ref == nil {
		return ""
	}
	switch ref.Kind {
	case "NON_NULL":
		inner := formatGQLType(ref.OfType)
		if inner == "" {
			return ""
		}
		return inner + "!"
	case "LIST":
		inner := formatGQLType(ref.OfType)
		if inner == "" {
			return ""
		}
		return "[" + inner + "]"
	default:
		return ref.Name
	}
}

func unwrapNamedType(ref *gqlTypeRef) (string, string) {
	cur := ref
	for cur != nil && (cur.Kind == "NON_NULL" || cur.Kind == "LIST") {
		cur = cur.OfType
	}
	if cur == nil {
		return "", ""
	}
	return cur.Kind, cur.Name
}

func gqlTypeToJSONSchema(ref *gqlTypeRef, typesByName map[string]gqlType, depth int) map[string]any {
	if ref == nil || depth > 6 {
		return map[string]any{}
	}
	switch ref.Kind {
	case "NON_NULL":
		return gqlTypeToJSONSchema(ref.OfType, typesByName, depth)
	case "LIST":
		return map[string]any{
			"type":  "array",
			"items": gqlTypeToJSONSchema(ref.OfType, typesByName, depth+1),
		}
	case "SCALAR":
		switch ref.Name {
		case "Int":
			return map[string]any{"type": "integer"}
		case "Float":
			return map[string]any{"type": "number"}
		case "Boolean":
			return map[string]any{"type": "boolean"}
		case "String", "ID":
			return map[string]any{"type": "string"}
		default:
			return map[string]any{"description": "GraphQL scalar " + ref.Name}
		}
	case "ENUM":
		out := map[string]any{"type": "string"}
		if t, ok := typesByName[ref.Name]; ok && len(t.EnumValues) > 0 {
			vals := make([]string, 0, len(t.EnumValues))
			for _, ev := range t.EnumValues {
				vals = append(vals, ev.Name)
			}
			out["enum"] = vals
		}
		return out
	case "INPUT_OBJECT":
		out := map[string]any{"type": "object"}
		if t, ok := typesByName[ref.Name]; ok && len(t.InputFields) > 0 {
			props := make(map[string]any, len(t.InputFields))
			var req []string
			for _, f := range t.InputFields {
				fs := gqlTypeToJSONSchema(f.Type, typesByName, depth+1)
				if desc := strings.TrimSpace(f.Description); desc != "" {
					fs["description"] = desc
				}
				props[f.Name] = fs
				if f.Type != nil && f.Type.Kind == "NON_NULL" && f.DefaultValue == nil {
					req = append(req, f.Name)
				}
			}
			out["properties"] = props
			if len(req) > 0 {
				sort.Strings(req)
				out["required"] = req
			}
		}
		return out
	default:
		return map[string]any{"type": "object"}
	}
}

func copyForwardedHeaders(dst, src http.Header) {
	for hdrName, vals := range src {
		canon := http.CanonicalHeaderKey(hdrName)
		if _, skip := skipForwardHeaders[canon]; skip {
			continue
		}
		if strings.HasPrefix(strings.ToLower(canon), "x-agent-plane-") {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func hashForwardedHeaders(src http.Header) string {
	var pairs []string
	for hdrName, vals := range src {
		canon := http.CanonicalHeaderKey(hdrName)
		if _, skip := skipForwardHeaders[canon]; skip {
			continue
		}
		if strings.HasPrefix(strings.ToLower(canon), "x-agent-plane-") {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, canon+"="+v)
		}
	}
	sort.Strings(pairs)
	hasher := sha256.New()
	for _, p := range pairs {
		_, _ = hasher.Write([]byte(p))
		_, _ = hasher.Write([]byte{0})
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func isAllowedBaseURL(u *url.URL) bool {
	if u == nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return true
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return true
		}
	}
	return false
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func writeToolError(w http.ResponseWriter, id json.RawMessage, message string) {
	writeRPC(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]any{
				{"type": "text", "text": message},
			},
		},
	})
}
