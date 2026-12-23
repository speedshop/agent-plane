package openapi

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
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	protocolVersion  = "2025-03-26"
	maxRequestBytes  = 4 << 20
	maxSpecBytes     = 32 << 20
	maxResponseBytes = 4 << 20
	defaultTimeout   = 30 * time.Second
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

var httpMethods = []string{"get", "post", "put", "patch", "delete", "head", "options"}

// SpecConfig describes one OpenAPI 3.x integration exposed over Streamable HTTP MCP.
type SpecConfig struct {
	SpecPath string `json:"spec_path,omitempty"`
	SpecURL  string `json:"spec_url,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	BaseURL  string `json:"base_url,omitempty"`
}

// FileConfig is the JSON configuration file loaded by Run.
type FileConfig struct {
	Specs map[string]SpecConfig `json:"specs"`
}

// Config configures the stateless OpenAPI-to-MCP HTTP handler.
type Config struct {
	Specs          map[string]SpecConfig
	UpstreamClient *http.Client
	SpecClient     *http.Client
	Logger         *log.Logger
}

type handler struct {
	specs          map[string]*compiledSpec
	specNames      []string
	upstreamClient *http.Client
	logger         *log.Logger
}

type compiledSpec struct {
	slug    string
	baseURL *url.URL
	tools   []mcpTool
	byName  map[string]compiledOp
}

type compiledOp struct {
	name       string
	method     string
	path       string
	pathParams map[string]struct{}
	queryNames map[string]struct{}
	hdrNames   map[string]struct{}
	hasBody    bool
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

// NewHandler loads and compiles every configured OpenAPI 3.x spec and returns a stateless Streamable HTTP MCP handler.
func NewHandler(cfg Config) (http.Handler, error) {
	if len(cfg.Specs) == 0 {
		return nil, errors.New("at least one OpenAPI spec is required")
	}

	upstreamClient := cfg.UpstreamClient
	if upstreamClient == nil {
		upstreamClient = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				Proxy:                 nil,
				ResponseHeaderTimeout: defaultTimeout,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	specClient := cfg.SpecClient
	if specClient == nil {
		specClient = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				Proxy:                 nil,
				ResponseHeaderTimeout: defaultTimeout,
			},
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	compiled := make(map[string]*compiledSpec, len(cfg.Specs))
	names := make([]string, 0, len(cfg.Specs))
	for slug, sc := range cfg.Specs {
		cleanSlug := strings.TrimSpace(slug)
		if cleanSlug == "" || strings.ContainsAny(cleanSlug, "/\\ \t\r\n") {
			return nil, fmt.Errorf("invalid spec slug %q", slug)
		}
		raw, err := loadSpecBytes(sc, specClient)
		if err != nil {
			return nil, fmt.Errorf("loading spec %q: %w", cleanSlug, err)
		}
		cs, err := compileSpec(cleanSlug, raw, sc.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("compiling spec %q: %w", cleanSlug, err)
		}
		compiled[cleanSlug] = cs
		names = append(names, cleanSlug)
	}
	sort.Strings(names)

	return &handler{
		specs:          compiled,
		specNames:      names,
		upstreamClient: upstreamClient,
		logger:         logger,
	}, nil
}

func loadSpecBytes(sc SpecConfig, client *http.Client) ([]byte, error) {
	var raw []byte
	var err error
	switch {
	case strings.TrimSpace(sc.SpecPath) != "":
		raw, err = os.ReadFile(strings.TrimSpace(sc.SpecPath))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxSpecBytes {
			return nil, errors.New("spec file exceeds maximum size")
		}
	case strings.TrimSpace(sc.SpecURL) != "":
		parsed, parseErr := url.Parse(strings.TrimSpace(sc.SpecURL))
		if parseErr != nil || !isAllowedBaseURL(parsed) {
			return nil, errors.New("spec_url must be an HTTPS or loopback HTTP URL")
		}
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, parsed.String(), nil)
		if reqErr != nil {
			return nil, reqErr
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			return nil, doErr
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("spec_url returned status %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxSpecBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxSpecBytes {
			return nil, errors.New("spec_url response exceeds maximum size")
		}
	default:
		return nil, errors.New("either spec_path or spec_url is required")
	}

	if expected := strings.TrimSpace(sc.SHA256); expected != "" {
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actual, expected) {
			return nil, fmt.Errorf("spec sha256 mismatch: got %s, want %s", actual, expected)
		}
	}
	return raw, nil
}

func compileSpec(slug string, raw []byte, baseURLOverride string) (*compiledSpec, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		if yamlErr := yaml.Unmarshal(raw, &doc); yamlErr != nil {
			return nil, fmt.Errorf("parsing OpenAPI spec: %w", err)
		}
		doc = normalizeYAMLMap(doc)
	}

	rawBase := strings.TrimSpace(baseURLOverride)
	if rawBase == "" {
		if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
			if first, ok := servers[0].(map[string]any); ok {
				if u, ok := first["url"].(string); ok {
					rawBase = strings.TrimSpace(u)
				}
			}
		}
	}
	parsedBase, err := url.Parse(rawBase)
	if err != nil || !isAllowedBaseURL(parsedBase) {
		return nil, fmt.Errorf("base_url %q must be an HTTPS or loopback HTTP URL", rawBase)
	}
	parsedBase.Path = strings.TrimSuffix(parsedBase.Path, "/")

	pathsObj, ok := doc["paths"].(map[string]any)
	if !ok || len(pathsObj) == 0 {
		return nil, errors.New("OpenAPI spec has no paths")
	}

	pathKeys := make([]string, 0, len(pathsObj))
	for k := range pathsObj {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)

	byName := make(map[string]compiledOp)
	tools := make([]mcpTool, 0)

	for _, pathPattern := range pathKeys {
		pathItem, ok := resolveRef(doc, pathsObj[pathPattern], 0).(map[string]any)
		if !ok {
			continue
		}
		sharedParams := extractParams(doc, pathItem["parameters"])
		for _, method := range httpMethods {
			opVal, exists := pathItem[method]
			if !exists {
				continue
			}
			opMap, ok := resolveRef(doc, opVal, 0).(map[string]any)
			if !ok {
				continue
			}

			toolName := deriveToolName(method, pathPattern, opMap)
			if _, dup := byName[toolName]; dup {
				toolName = fmt.Sprintf("%s_%s", toolName, method)
			}

			opParams := append([]map[string]any{}, sharedParams...)
			opParams = append(opParams, extractParams(doc, opMap["parameters"])...)

			props := make(map[string]any)
			required := make([]string, 0)
			pathParams := make(map[string]struct{})
			queryNames := make(map[string]struct{})
			hdrNames := make(map[string]struct{})

			for _, p := range opParams {
				pName, _ := p["name"].(string)
				pIn, _ := p["in"].(string)
				if pName == "" {
					continue
				}
				switch pIn {
				case "path":
					pathParams[pName] = struct{}{}
				case "query":
					queryNames[pName] = struct{}{}
				case "header":
					hdrNames[pName] = struct{}{}
				default:
					continue
				}
				schema := map[string]any{"type": "string"}
				if s, ok := resolveRef(doc, p["schema"], 0).(map[string]any); ok {
					schema = sanitizeSchema(doc, s, 0)
				}
				if desc, ok := p["description"].(string); ok && desc != "" {
					schema["description"] = desc
				}
				props[pName] = schema
				if req, _ := p["required"].(bool); req || pIn == "path" {
					required = append(required, pName)
				}
			}

			hasBody := false
			if rb, ok := resolveRef(doc, opMap["requestBody"], 0).(map[string]any); ok {
				hasBody = true
				bodySchema := map[string]any{"type": "object"}
				if content, ok := rb["content"].(map[string]any); ok {
					if appJSON, ok := content["application/json"].(map[string]any); ok {
						if s, ok := resolveRef(doc, appJSON["schema"], 0).(map[string]any); ok {
							bodySchema = sanitizeSchema(doc, s, 0)
						}
					}
				}
				if desc, ok := rb["description"].(string); ok && desc != "" {
					bodySchema["description"] = desc
				}
				props["body"] = bodySchema
				if req, _ := rb["required"].(bool); req {
					required = append(required, "body")
				}
			}

			inputSchema := map[string]any{
				"type":       "object",
				"properties": props,
			}
			if len(required) > 0 {
				sort.Strings(required)
				inputSchema["required"] = uniqueStrings(required)
			}

			desc := strings.TrimSpace(stringField(opMap, "summary"))
			if longDesc := strings.TrimSpace(stringField(opMap, "description")); longDesc != "" {
				if desc == "" {
					desc = longDesc
				} else if !strings.Contains(longDesc, desc) {
					desc = desc + "\n\n" + longDesc
				}
			}

			byName[toolName] = compiledOp{
				name:       toolName,
				method:     strings.ToUpper(method),
				path:       pathPattern,
				pathParams: pathParams,
				queryNames: queryNames,
				hdrNames:   hdrNames,
				hasBody:    hasBody,
			}
			tools = append(tools, mcpTool{
				Name:        toolName,
				Description: desc,
				InputSchema: inputSchema,
			})
		}
	}

	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return &compiledSpec{
		slug:    slug,
		baseURL: parsedBase,
		tools:   tools,
		byName:  byName,
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "specs": h.specNames})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimPrefix(r.URL.Path, "/mcp/")
	spec, ok := h.specs[slug]
	if !ok {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(rawBody) == 0 || len(rawBody) > maxRequestBytes {
		http.Error(w, "invalid request body", http.StatusBadRequest)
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
				"serverInfo":      map[string]any{"name": "agent-plane-openapi-" + spec.slug, "version": "1.0.0"},
			},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "tools/list":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": spec.tools},
		})
	case "tools/call":
		h.handleToolCall(w, r, spec, req)
	default:
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		})
	}
}

func (h *handler) handleToolCall(w http.ResponseWriter, r *http.Request, spec *compiledSpec, req rpcRequest) {
	var params callParams
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "invalid tool call params"},
		})
		return
	}

	op, ok := spec.byName[params.Name]
	if !ok {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)},
		})
		return
	}

	targetPath := op.path
	for pName := range op.pathParams {
		rawVal, exists := params.Arguments[pName]
		if !exists || rawVal == nil {
			writeToolError(w, req.ID, fmt.Sprintf("missing required path parameter %q", pName))
			return
		}
		strVal := stringifyArg(rawVal)
		if !isSafePathSegment(strVal) {
			writeToolError(w, req.ID, fmt.Sprintf("invalid path parameter %q", pName))
			return
		}
		targetPath = strings.ReplaceAll(targetPath, "{"+pName+"}", url.PathEscape(strVal))
	}

	targetURL := *spec.baseURL
	if !strings.HasPrefix(targetPath, "/") {
		targetPath = "/" + targetPath
	}
	targetURL.Path = strings.TrimSuffix(spec.baseURL.Path, "/") + targetPath

	query := url.Values{}
	for qName := range op.queryNames {
		if rawVal, exists := params.Arguments[qName]; exists && rawVal != nil {
			switch typed := rawVal.(type) {
			case []any:
				for _, item := range typed {
					query.Add(qName, stringifyArg(item))
				}
			default:
				query.Set(qName, stringifyArg(rawVal))
			}
		}
	}
	targetURL.RawQuery = query.Encode()

	var bodyReader io.Reader
	hasJSONBody := false
	if op.hasBody {
		if bodyVal, exists := params.Arguments["body"]; exists && bodyVal != nil {
			encoded, err := json.Marshal(bodyVal)
			if err != nil {
				writeToolError(w, req.ID, "failed to encode JSON request body")
				return
			}
			bodyReader = bytes.NewReader(encoded)
			hasJSONBody = true
		}
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), op.method, targetURL.String(), bodyReader)
	if err != nil {
		writeToolError(w, req.ID, "failed to build upstream request")
		return
	}
	upstreamReq.Header.Set("Accept", "application/json")
	if hasJSONBody {
		upstreamReq.Header.Set("Content-Type", "application/json")
	}

	for hdrName, vals := range r.Header {
		canon := http.CanonicalHeaderKey(hdrName)
		if _, skip := skipForwardHeaders[canon]; skip {
			continue
		}
		if strings.HasPrefix(strings.ToLower(canon), "x-agent-plane-") {
			continue
		}
		for _, v := range vals {
			upstreamReq.Header.Add(canon, v)
		}
	}

	for hName := range op.hdrNames {
		if rawVal, exists := params.Arguments[hName]; exists && rawVal != nil {
			val := stringifyArg(rawVal)
			if !strings.ContainsAny(val, "\r\n") && !strings.EqualFold(hName, "Authorization") && !strings.EqualFold(hName, "Host") {
				upstreamReq.Header.Set(hName, val)
			}
		}
	}

	resp, err := h.upstreamClient.Do(upstreamReq)
	if err != nil {
		h.logger.Printf("openapi upstream error spec=%s tool=%s err=%v", spec.slug, op.name, err)
		writeToolError(w, req.ID, fmt.Sprintf("upstream request failed: %v", err))
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		writeToolError(w, req.ID, "failed to read upstream response")
		return
	}
	truncated := false
	if len(respBody) > maxResponseBytes {
		respBody = respBody[:maxResponseBytes]
		truncated = true
	}

	payload := map[string]any{
		"status": resp.StatusCode,
	}
	if truncated {
		payload["truncated"] = true
	}
	var parsedBody any
	if json.Unmarshal(respBody, &parsedBody) == nil {
		payload["body"] = parsedBody
	} else {
		payload["body"] = string(respBody)
	}
	encodedResult, _ := json.Marshal(payload)

	writeRPC(w, rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"isError": resp.StatusCode >= 400,
			"content": []map[string]any{
				{"type": "text", "text": string(encodedResult)},
			},
		},
	})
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

func isSafePathSegment(val string) bool {
	if val == "" || val == "." || val == ".." {
		return false
	}
	if strings.ContainsAny(val, "/\\?#\r\n") {
		return false
	}
	return true
}

func stringifyArg(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return strings.Trim(string(b), `"`)
	}
}

func deriveToolName(method, pathPattern string, opMap map[string]any) string {
	opID := strings.TrimSpace(stringField(opMap, "operationId"))
	if opID == "" {
		clean := strings.Trim(pathPattern, "/")
		clean = strings.NewReplacer("/", "_", "{", "", "}", "", "-", "_", ".", "_").Replace(clean)
		opID = strings.ToLower(method) + "_" + clean
	}
	if tags, ok := opMap["tags"].([]any); ok && len(tags) > 0 {
		if firstTag, ok := tags[0].(string); ok && strings.TrimSpace(firstTag) != "" {
			prefix := toCamelTag(firstTag)
			if prefix != "" && !strings.HasPrefix(opID, prefix+".") && !strings.Contains(opID, ".") {
				return prefix + "." + opID
			}
		}
	}
	return opID
}

func toCamelTag(tag string) string {
	parts := strings.FieldsFunc(strings.TrimSpace(tag), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(parts) == 0 {
		return ""
	}
	var b strings.Builder
	for i, part := range parts {
		lower := strings.ToLower(part)
		if i == 0 {
			b.WriteString(lower)
			continue
		}
		runes := []rune(lower)
		runes[0] = unicode.ToUpper(runes[0])
		b.WriteString(string(runes))
	}
	return b.String()
}

func extractParams(doc map[string]any, raw any) []map[string]any {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := resolveRef(doc, item, 0).(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func resolveRef(doc map[string]any, val any, depth int) any {
	if depth > 12 {
		return val
	}
	m, ok := val.(map[string]any)
	if !ok {
		return val
	}
	ref, ok := m["$ref"].(string)
	if !ok || !strings.HasPrefix(ref, "#/") {
		return val
	}
	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = doc
	for _, part := range parts {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		curMap, ok := cur.(map[string]any)
		if !ok {
			return val
		}
		next, exists := curMap[part]
		if !exists {
			return val
		}
		cur = next
	}
	return resolveRef(doc, cur, depth+1)
}

func sanitizeSchema(doc map[string]any, raw map[string]any, depth int) map[string]any {
	if depth > 6 {
		return map[string]any{"type": "object"}
	}
	resolved, ok := resolveRef(doc, raw, 0).(map[string]any)
	if !ok {
		return map[string]any{"type": "string"}
	}
	out := make(map[string]any)
	for _, k := range []string{"type", "description", "format", "enum", "required", "minimum", "maximum", "pattern"} {
		if v, exists := resolved[k]; exists {
			out[k] = v
		}
	}
	if props, ok := resolved["properties"].(map[string]any); ok {
		cleanProps := make(map[string]any, len(props))
		for pk, pv := range props {
			if pm, ok := resolveRef(doc, pv, 0).(map[string]any); ok {
				cleanProps[pk] = sanitizeSchema(doc, pm, depth+1)
			}
		}
		out["properties"] = cleanProps
		if _, hasType := out["type"]; !hasType {
			out["type"] = "object"
		}
	}
	if items, ok := resolveRef(doc, resolved["items"], 0).(map[string]any); ok {
		out["items"] = sanitizeSchema(doc, items, depth+1)
		if _, hasType := out["type"]; !hasType {
			out["type"] = "array"
		}
	}
	if _, hasType := out["type"]; !hasType {
		out["type"] = "object"
	}
	return out
}

func normalizeYAMLMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeYAMLValue(v)
	}
	return out
}

func normalizeYAMLValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return normalizeYAMLMap(typed)
	case map[any]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	var prev string
	for i, s := range in {
		if i > 0 && s == prev {
			continue
		}
		out = append(out, s)
		prev = s
	}
	return out
}
