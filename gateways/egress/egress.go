package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

const (
	standInPrefix            = "ap_si_"
	sandboxAttestationHeader = "X-Agent-Plane-Sandbox-Attestation"
	maxBrokerRespLen         = 64 << 10
	defaultTimeout           = 30 * time.Second
)

var defaultAllowedHosts = []string{"api.github.com", "github.com"}

// Config configures the stand-in egress proxy handler.
type Config struct {
	BrokerURL      string
	BrokerToken    string
	UpstreamURL    string
	AllowedHosts   []string
	BrokerClient   *http.Client
	UpstreamClient *http.Client
	Logger         *log.Logger
}

type handler struct {
	brokerProxyEndpoint string
	brokerToken         string
	upstreamBase        *url.URL
	allowedHosts        map[string]struct{}
	brokerClient        *http.Client
	logger              *log.Logger
}

type authInfo struct {
	mode  string
	token string
}

// NewHandler builds a fail-closed HTTP stand-in egress proxy handler that
// forwards all requests through Access Broker /v1/stand_ins/proxy so raw
// upstream credentials never leave Broker.
func NewHandler(cfg Config) (http.Handler, error) {
	if strings.TrimSpace(cfg.BrokerURL) == "" {
		return nil, errors.New("broker URL is required")
	}
	if strings.TrimSpace(cfg.BrokerToken) == "" {
		return nil, errors.New("broker token is required")
	}

	brokerBase, brokerClient, err := gwhttp.ConfigureBrokerClient(cfg.BrokerURL, cfg.BrokerClient, defaultTimeout)
	if err != nil {
		return nil, err
	}
	brokerProxyEndpoint := brokerBase + "/v1/stand_ins/proxy"

	var upstreamBase *url.URL
	if strings.TrimSpace(cfg.UpstreamURL) != "" {
		parsed, err := url.Parse(cfg.UpstreamURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, fmt.Errorf("invalid upstream URL: %q", cfg.UpstreamURL)
		}
		upstreamBase = parsed
	}

	hosts := cfg.AllowedHosts
	if len(hosts) == 0 {
		hosts = defaultAllowedHosts
	}
	allowed := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		normalized := strings.ToLower(strings.TrimSpace(host))
		if normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	return &handler{
		brokerProxyEndpoint: brokerProxyEndpoint,
		brokerToken:         cfg.BrokerToken,
		upstreamBase:        upstreamBase,
		allowedHosts:        allowed,
		brokerClient:        brokerClient,
		logger:              logger,
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodGet && !r.URL.IsAbs() && r.URL.Path == "/health" {
		gwhttp.WriteHealthOK(w)
		return
	}

	authHeader := r.Header.Get("Authorization")
	if strings.TrimSpace(authHeader) == "" && isGitSmartHTTPPath(r.URL.Path) {
		w.Header().Set("WWW-Authenticate", `Basic realm="agent-plane"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	auth, ok := extractStandIn(authHeader)
	if !ok {
		h.logger.Printf("egress denied method=%s reason=missing_or_invalid_stand_in", r.Method)
		writeError(w, r, http.StatusForbidden, "forbidden")
		return
	}

	attestation := strings.TrimSpace(r.Header.Get(sandboxAttestationHeader))
	if attestation == "" {
		h.logger.Printf("egress denied method=%s reason=missing_sandbox_attestation", r.Method)
		writeError(w, r, http.StatusForbidden, "forbidden")
		return
	}

	targetURL, targetHost, err := h.resolveTarget(r)
	if err != nil {
		h.logger.Printf("egress denied method=%s host=%s reason=target_not_allowed", r.Method, targetHost)
		writeError(w, r, http.StatusForbidden, "forbidden")
		return
	}

	target := extractTarget(r, targetURL.Path)
	if target.conflict {
		h.logger.Printf("egress denied method=%s host=%s reason=conflicting_repositories", r.Method, targetHost)
		writeError(w, r, http.StatusForbidden, "forbidden")
		return
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.brokerProxyEndpoint, r.Body)
	if err != nil {
		h.logger.Printf("egress failed method=%s host=%s status=502 reason=build_request", r.Method, targetHost)
		writeError(w, r, http.StatusBadGateway, "bad gateway")
		return
	}
	upstreamReq.ContentLength = r.ContentLength

	gwhttp.CopySafeHeaders(upstreamReq.Header, r.Header)
	upstreamReq.Header.Del("Authorization")
	upstreamReq.Header.Del("Proxy-Authorization")
	upstreamReq.Header.Del("X-Agent-Plane-Repository")
	upstreamReq.Header.Del("X-Agent-Plane-Identity-Check")
	upstreamReq.Header.Del("X-Agent-Plane-GraphQL-Upstream-Scoped")
	upstreamReq.Header.Del(sandboxAttestationHeader)
	upstreamReq.Header.Set("Authorization", "Bearer "+h.brokerToken)
	upstreamReq.Header.Set("X-Agent-Plane-Target-URL", targetURL.String())
	upstreamReq.Header.Set("X-Agent-Plane-Target-Method", r.Method)
	upstreamReq.Header.Set("X-Agent-Plane-Auth-Mode", auth.mode)
	upstreamReq.Header.Set("X-Agent-Plane-Stand-In-Token", auth.token)
	upstreamReq.Header.Set(sandboxAttestationHeader, attestation)
	if target.repo != "" {
		upstreamReq.Header.Set("X-Agent-Plane-Repository", target.repo)
	}
	if target.identityCheck {
		upstreamReq.Header.Set("X-Agent-Plane-Identity-Check", "true")
	}
	if target.graphqlUpstreamScoped {
		upstreamReq.Header.Set("X-Agent-Plane-GraphQL-Upstream-Scoped", "true")
	}

	resp, err := h.brokerClient.Do(upstreamReq)
	if err != nil {
		h.logger.Printf("egress failed method=%s host=%s status=502 reason=broker_unreachable", r.Method, targetHost)
		writeError(w, r, http.StatusBadGateway, "bad gateway")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		h.logger.Printf("egress denied method=%s host=%s status=403 reason=broker_refused", r.Method, targetHost)
		writeError(w, r, http.StatusForbidden, "forbidden")
		return
	}

	gwhttp.CopySafeHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	h.logger.Printf("egress forwarded method=%s host=%s status=%d", r.Method, targetHost, resp.StatusCode)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if isGitSmartHTTPPath(r.URL.Path) {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func isGitSmartHTTPPath(rawPath string) bool {
	return strings.HasSuffix(rawPath, "/info/refs") ||
		strings.HasSuffix(rawPath, "/git-upload-pack") ||
		strings.HasSuffix(rawPath, "/git-receive-pack")
}

func extractStandIn(header string) (authInfo, bool) {
	if header == "" {
		return authInfo{}, false
	}
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 {
		return authInfo{}, false
	}
	scheme := strings.ToLower(parts[0])
	value := strings.TrimSpace(parts[1])
	if value == "" {
		return authInfo{}, false
	}

	switch scheme {
	case "bearer", "token":
		if !validStandInToken(value) {
			return authInfo{}, false
		}
		return authInfo{mode: "bearer", token: value}, true
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return authInfo{}, false
		}
		user, pass, hasColon := strings.Cut(string(decoded), ":")
		if !hasColon {
			return authInfo{}, false
		}
		if validStandInToken(pass) {
			return authInfo{mode: "basic", token: pass}, true
		}
		if pass == "" && validStandInToken(user) {
			return authInfo{mode: "basic", token: user}, true
		}
		return authInfo{}, false
	default:
		return authInfo{}, false
	}
}

func validStandInToken(token string) bool {
	if !strings.HasPrefix(token, standInPrefix) || len(token) <= len(standInPrefix) {
		return false
	}
	return !strings.ContainsAny(token, " \t\r\n")
}

func (h *handler) resolveTarget(r *http.Request) (*url.URL, string, error) {
	if h.upstreamBase != nil {
		target := *h.upstreamBase
		basePath := strings.TrimRight(h.upstreamBase.Path, "/")
		reqPath := r.URL.Path
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
		if strings.EqualFold(target.Hostname(), "github.com") {
			if rest, ok := strings.CutPrefix(reqPath, "/api/v3/"); ok {
				target.Host = "api.github.com"
				reqPath = "/" + rest
			} else if reqPath == "/api/graphql" || reqPath == "/graphql" {
				target.Host = "api.github.com"
				reqPath = "/graphql"
			} else if strings.HasPrefix(reqPath, "/repos/") || strings.HasPrefix(reqPath, "/search/") {
				target.Host = "api.github.com"
			}
		}
		target.Path = basePath + reqPath
		target.RawQuery = r.URL.RawQuery
		return &target, target.Host, nil
	}

	if r.URL.IsAbs() && (r.URL.Scheme == "http" || r.URL.Scheme == "https") && r.URL.Host != "" {
		host := strings.ToLower(r.URL.Hostname())
		if _, ok := h.allowedHosts[host]; !ok {
			return nil, r.URL.Host, errors.New("host not allowed")
		}
		target := *r.URL
		return &target, target.Host, nil
	}

	return nil, r.Host, errors.New("missing upstream target")
}

type egressTarget struct {
	repo                  string
	identityCheck         bool
	graphqlUpstreamScoped bool
	conflict              bool
}

func extractTarget(r *http.Request, reqPath string) egressTarget {
	if explicit := strings.TrimSpace(r.Header.Get("X-Agent-Plane-Repository")); explicit != "" {
		return egressTarget{repo: explicit}
	}

	trimmed := strings.TrimPrefix(reqPath, "/")
	segments := strings.Split(trimmed, "/")

	if len(segments) >= 3 && segments[0] == "repos" && segments[1] != "" && segments[2] != "" {
		return egressTarget{repo: segments[1] + "/" + segments[2]}
	}
	if len(segments) >= 5 && segments[0] == "api" && segments[1] == "v3" && segments[2] == "repos" && segments[3] != "" && segments[4] != "" {
		return egressTarget{repo: segments[3] + "/" + segments[4]}
	}

	if len(segments) >= 2 && segments[0] != "" && segments[1] != "" {
		owner := segments[0]
		repo := segments[1]
		if strings.HasSuffix(repo, ".git") {
			repo = strings.TrimSuffix(repo, ".git")
			if repo != "" {
				return egressTarget{repo: owner + "/" + repo}
			}
		}
		if len(segments) >= 3 && (segments[2] == "info" || segments[2] == "git-receive-pack" || segments[2] == "git-upload-pack") {
			return egressTarget{repo: owner + "/" + repo}
		}
	}

	if r.Method == http.MethodGet {
		apiPath := strings.TrimPrefix(trimmed, "api/v3")
		apiPath = strings.Trim(apiPath, "/")
		switch apiPath {
		case "", "user", "meta", "rate_limit":
			return egressTarget{identityCheck: true}
		}
		if strings.HasPrefix(apiPath, "search/") {
			if searchRepo := extractSearchQueryRepo(r.URL.Query().Get("q")); searchRepo != "" {
				return egressTarget{repo: searchRepo}
			}
			return egressTarget{}
		}
	}

	if (trimmed == "graphql" || trimmed == "api/graphql") && r.Method == http.MethodPost && r.Body != nil {
		const maxGraphQLPeek = 256 * 1024
		peek, err := io.ReadAll(io.LimitReader(r.Body, maxGraphQLPeek))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), r.Body))
		if err == nil && len(peek) > 0 {
			return extractGraphQLTarget(peek)
		}
	}

	return egressTarget{}
}

func extractGraphQLTarget(body []byte) egressTarget {
	var gql struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if json.Unmarshal(body, &gql) != nil || strings.TrimSpace(gql.Query) == "" {
		return egressTarget{}
	}

	resolved := ""
	addCandidate := func(candidate string) bool {
		if candidate == "" {
			return true
		}
		if resolved != "" && !strings.EqualFold(resolved, candidate) {
			return false
		}
		resolved = candidate
		return true
	}

	if gql.Variables != nil {
		owner, _ := gql.Variables["owner"].(string)
		repoName, _ := gql.Variables["repo"].(string)
		if repoName == "" {
			repoName, _ = gql.Variables["name"].(string)
		}
		if validRepoPart(owner) && validRepoPart(repoName) {
			if !addCandidate(owner + "/" + repoName) {
				return egressTarget{conflict: true}
			}
		}

		indexedRepo, indexedConflict := extractIndexedGraphQLRepo(gql.Variables)
		if indexedConflict || !addCandidate(indexedRepo) {
			return egressTarget{conflict: true}
		}

		if isSafeGraphQLSearchQuery(gql.Query) {
			for _, varKey := range []string{"q", "query"} {
				if searchQuery, ok := gql.Variables[varKey].(string); ok {
					if searchRepo := extractSearchQueryRepo(searchQuery); searchRepo != "" {
						if !addCandidate(searchRepo) {
							return egressTarget{conflict: true}
						}
					}
				}
			}
		}
	}

	if isSafeGraphQLSearchQuery(gql.Query) {
		if m := graphqlInlineSearchQueryRe.FindStringSubmatch(gql.Query); len(m) == 2 {
			var inlineQuery string
			if json.Unmarshal([]byte(`"`+m[1]+`"`), &inlineQuery) == nil {
				if searchRepo := extractSearchQueryRepo(inlineQuery); searchRepo != "" {
					if !addCandidate(searchRepo) {
						return egressTarget{conflict: true}
					}
				}
			}
		}
	}

	for _, m := range graphqlInlineRepoRe.FindAllStringSubmatch(gql.Query, -1) {
		if len(m) == 3 && validRepoPart(m[1]) && validRepoPart(m[2]) {
			if !addCandidate(m[1] + "/" + m[2]) {
				return egressTarget{conflict: true}
			}
		}
	}

	if resolved != "" {
		return egressTarget{repo: resolved}
	}
	if isReadOnlyMetadataGraphQL(gql.Query) {
		return egressTarget{identityCheck: true}
	}
	if containsGraphQLSearchOrOrg(gql.Query) {
		return egressTarget{}
	}
	return egressTarget{graphqlUpstreamScoped: true}
}

func extractIndexedGraphQLRepo(vars map[string]any) (string, bool) {
	resolved := ""
	for k, v := range vars {
		if !strings.HasPrefix(k, "repo_") || !strings.HasSuffix(k, "_owner") {
			continue
		}
		owner, _ := v.(string)
		nameKey := strings.TrimSuffix(k, "_owner") + "_name"
		repoName, _ := vars[nameKey].(string)
		if !validRepoPart(owner) || !validRepoPart(repoName) {
			continue
		}
		candidate := owner + "/" + repoName
		if resolved != "" && !strings.EqualFold(resolved, candidate) {
			return "", true
		}
		resolved = candidate
	}
	return resolved, false
}

func containsGraphQLSearchOrOrg(query string) bool {
	lower := strings.ToLower(query)
	for _, token := range []string{"search(", "search (", "organization(", "organization ("} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func extractSearchQueryRepo(query string) string {
	tokens, ok := tokenizeSearchQuery(query)
	if !ok {
		return ""
	}
	resolved := ""
	prevWasNot := false
	for _, tok := range tokens {
		if tok.quoted {
			prevWasNot = false
			continue
		}
		lower := strings.ToLower(tok.text)
		if lower == "or" || lower == "||" {
			return ""
		}
		if strings.HasPrefix(lower, "-repo:") {
			return ""
		}
		if strings.HasPrefix(lower, "repo:") {
			if prevWasNot {
				return ""
			}
			val := tok.text[len("repo:"):]
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			owner, repo, hasSlash := strings.Cut(val, "/")
			if !hasSlash || !validRepoPart(owner) || !validRepoPart(repo) {
				return ""
			}
			candidate := owner + "/" + repo
			if resolved != "" && !strings.EqualFold(resolved, candidate) {
				return ""
			}
			resolved = candidate
			prevWasNot = false
			continue
		}
		prevWasNot = lower == "not"
	}
	return resolved
}

type searchToken struct {
	text   string
	quoted bool
}

func tokenizeSearchQuery(query string) ([]searchToken, bool) {
	var tokens []searchToken
	i := 0
	n := len(query)
	for i < n {
		for i < n && (query[i] == ' ' || query[i] == '\t' || query[i] == '\r' || query[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if query[i] == '"' {
			start := i
			i++
			for i < n && query[i] != '"' {
				if query[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i >= n {
				return nil, false
			}
			i++
			tokens = append(tokens, searchToken{text: query[start:i], quoted: true})
			continue
		}
		start := i
		for i < n && query[i] != ' ' && query[i] != '\t' && query[i] != '\r' && query[i] != '\n' {
			if query[i] == '"' {
				i++
				for i < n && query[i] != '"' {
					if query[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					i++
				}
				if i >= n {
					return nil, false
				}
			}
			i++
		}
		tokens = append(tokens, searchToken{text: query[start:i], quoted: false})
	}
	return tokens, true
}

func isSafeGraphQLSearchQuery(query string) bool {
	lower := strings.ToLower(query)
	if !strings.Contains(lower, "search(") && !strings.Contains(lower, "search (") {
		return false
	}
	for _, forbidden := range []string{"mutation", "organization(", "organization (", "repository(", "repository ("} {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}
	return true
}

func isReadOnlyMetadataGraphQL(query string) bool {
	lower := strings.ToLower(query)
	isViewer := strings.Contains(lower, "viewer")
	isIntrospection := strings.Contains(lower, "__type") || strings.Contains(lower, "__schema")
	if !isViewer && !isIntrospection {
		return false
	}
	for _, forbidden := range []string{"mutation", "repository", "organization", "search("} {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}
	return true
}

var graphqlInlineRepoRe = regexp.MustCompile(`repository\s*\(\s*owner\s*:\s*"([^"]+)"\s*,\s*name\s*:\s*"([^"]+)"`)
var graphqlInlineSearchQueryRe = regexp.MustCompile(`search\s*\([^)]*\bquery\s*:\s*"((?:\\.|[^"\\])*)"`)

func validRepoPart(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\ \t\r\n")
}
