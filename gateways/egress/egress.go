package egress

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	standInPrefix            = "ap_si_"
	sandboxAttestationHeader = "X-Agent-Plane-Sandbox-Attestation"
	maxBrokerRespLen         = 64 << 10
	defaultTimeout           = 30 * time.Second
)

var defaultAllowedHosts = []string{"api.github.com", "github.com"}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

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
	mode  string // "bearer" or "basic"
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

	brokerProxyEndpoint, brokerClient, err := configureBrokerClient(cfg.BrokerURL, cfg.BrokerClient)
	if err != nil {
		return nil, err
	}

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

func configureBrokerClient(rawURL string, override *http.Client) (string, *http.Client, error) {
	if strings.HasPrefix(rawURL, "unix://") {
		sockPath := strings.TrimPrefix(rawURL, "unix://")
		if sockPath == "" || !strings.HasPrefix(sockPath, "/") {
			return "", nil, errors.New("invalid unix broker URL")
		}
		client := override
		if client == nil {
			transport := &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var dialer net.Dialer
					return dialer.DialContext(ctx, "unix", sockPath)
				},
				DisableKeepAlives:     true,
				ResponseHeaderTimeout: defaultTimeout,
			}
			client = &http.Client{
				Transport: transport,
				Timeout:   defaultTimeout,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		return "http://localhost/v1/stand_ins/proxy", client, nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", nil, fmt.Errorf("invalid broker URL: %q", rawURL)
	}
	basePath := strings.TrimRight(parsed.Path, "/")
	endpoint := fmt.Sprintf("%s://%s%s/v1/stand_ins/proxy", parsed.Scheme, parsed.Host, basePath)

	client := override
	if client == nil {
		client = &http.Client{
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
	return endpoint, client, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodGet && !r.URL.IsAbs() && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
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
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	attestation := strings.TrimSpace(r.Header.Get(sandboxAttestationHeader))
	if attestation == "" {
		h.logger.Printf("egress denied method=%s reason=missing_sandbox_attestation", r.Method)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	targetURL, targetHost, err := h.resolveTarget(r)
	if err != nil {
		h.logger.Printf("egress denied method=%s host=%s reason=target_not_allowed", r.Method, targetHost)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	repo, identityCheck := extractRepositoryOrIdentity(r, targetURL.Path)

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.brokerProxyEndpoint, r.Body)
	if err != nil {
		h.logger.Printf("egress failed method=%s host=%s status=502 reason=build_request", r.Method, targetHost)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	upstreamReq.ContentLength = r.ContentLength

	copySafeHeaders(upstreamReq.Header, r.Header)
	upstreamReq.Header.Del("Authorization")
	upstreamReq.Header.Del("Proxy-Authorization")
	upstreamReq.Header.Del("X-Agent-Plane-Repository")
	upstreamReq.Header.Del("X-Agent-Plane-Identity-Check")
	upstreamReq.Header.Del(sandboxAttestationHeader)
	upstreamReq.Header.Set("Authorization", "Bearer "+h.brokerToken)
	upstreamReq.Header.Set("X-Agent-Plane-Target-URL", targetURL.String())
	upstreamReq.Header.Set("X-Agent-Plane-Target-Method", r.Method)
	upstreamReq.Header.Set("X-Agent-Plane-Auth-Mode", auth.mode)
	upstreamReq.Header.Set("X-Agent-Plane-Stand-In-Token", auth.token)
	upstreamReq.Header.Set(sandboxAttestationHeader, attestation)
	if repo != "" {
		upstreamReq.Header.Set("X-Agent-Plane-Repository", repo)
	}
	if identityCheck {
		upstreamReq.Header.Set("X-Agent-Plane-Identity-Check", "true")
	}

	resp, err := h.brokerClient.Do(upstreamReq)
	if err != nil {
		h.logger.Printf("egress failed method=%s host=%s status=502 reason=broker_unreachable", r.Method, targetHost)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		h.logger.Printf("egress denied method=%s host=%s status=403 reason=broker_refused", r.Method, targetHost)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	copySafeHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	h.logger.Printf("egress forwarded method=%s host=%s status=%d", r.Method, targetHost, resp.StatusCode)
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
			} else if strings.HasPrefix(reqPath, "/repos/") {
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

func extractRepositoryOrIdentity(r *http.Request, reqPath string) (string, bool) {
	if explicit := strings.TrimSpace(r.Header.Get("X-Agent-Plane-Repository")); explicit != "" {
		return explicit, false
	}

	trimmed := strings.TrimPrefix(reqPath, "/")
	segments := strings.Split(trimmed, "/")

	// GitHub REST API: /repos/{owner}/{repo}... or /api/v3/repos/{owner}/{repo}...
	if len(segments) >= 3 && segments[0] == "repos" && segments[1] != "" && segments[2] != "" {
		return segments[1] + "/" + segments[2], false
	}
	if len(segments) >= 5 && segments[0] == "api" && segments[1] == "v3" && segments[2] == "repos" && segments[3] != "" && segments[4] != "" {
		return segments[3] + "/" + segments[4], false
	}

	// Git HTTP smart protocol: /{owner}/{repo}.git/... or /{owner}/{repo}/info/refs or /git-receive-pack or /git-upload-pack
	if len(segments) >= 2 && segments[0] != "" && segments[1] != "" {
		owner := segments[0]
		repo := segments[1]
		if strings.HasSuffix(repo, ".git") {
			repo = strings.TrimSuffix(repo, ".git")
			if repo != "" {
				return owner + "/" + repo, false
			}
		}
		if len(segments) >= 3 && (segments[2] == "info" || segments[2] == "git-receive-pack" || segments[2] == "git-upload-pack") {
			return owner + "/" + repo, false
		}
	}

	// Safe read-only GitHub REST identity/discovery endpoints used by `gh auth status`
	if r.Method == http.MethodGet {
		apiPath := strings.TrimPrefix(trimmed, "api/v3")
		apiPath = strings.Trim(apiPath, "/")
		switch apiPath {
		case "", "user", "meta", "rate_limit":
			return "", true
		}
	}

	// GitHub GraphQL API (used by `gh issue list`, `gh pr list`, `gh repo view`, `gh auth status`, etc.):
	// extract owner/repo from JSON variables while restoring r.Body for forwarding.
	if (trimmed == "graphql" || trimmed == "api/graphql") && r.Method == http.MethodPost && r.Body != nil {
		const maxGraphQLPeek = 256 * 1024
		peek, err := io.ReadAll(io.LimitReader(r.Body, maxGraphQLPeek))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), r.Body))
		if err == nil && len(peek) > 0 {
			var gql struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			if json.Unmarshal(peek, &gql) == nil {
				if gql.Variables != nil {
					owner, _ := gql.Variables["owner"].(string)
					repoName, _ := gql.Variables["repo"].(string)
					if repoName == "" {
						repoName, _ = gql.Variables["name"].(string)
					}
					if validRepoPart(owner) && validRepoPart(repoName) {
						return owner + "/" + repoName, false
					}
					// gh CLI RepositoryNetwork queries use repo_0_owner / repo_0_name (etc.)
					if indexedRepo := extractIndexedGraphQLRepo(gql.Variables); indexedRepo != "" {
						return indexedRepo, false
					}
					// gh issue list / gh pr list use GraphQL search with variables.query containing repo:owner/name
					if searchQuery, ok := gql.Variables["query"].(string); ok {
						if searchRepo := extractSearchQueryRepo(searchQuery); searchRepo != "" {
							return searchRepo, false
						}
					}
				}
				if m := graphqlInlineRepoRe.FindStringSubmatch(gql.Query); len(m) == 3 {
					if validRepoPart(m[1]) && validRepoPart(m[2]) {
						return m[1] + "/" + m[2], false
					}
				}
				if isReadOnlyMetadataGraphQL(gql.Query) {
					return "", true
				}
			}
		}
	}

	return "", false
}

func extractIndexedGraphQLRepo(vars map[string]any) string {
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
		if resolved != "" && resolved != candidate {
			return ""
		}
		resolved = candidate
	}
	return resolved
}

var graphqlSearchRepoRe = regexp.MustCompile(`(?i)\brepo:([^\s"'/]+)/([^\s"'/]+)`)

func extractSearchQueryRepo(query string) string {
	matches := graphqlSearchRepoRe.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return ""
	}
	resolved := ""
	for _, m := range matches {
		if len(m) != 3 || !validRepoPart(m[1]) || !validRepoPart(m[2]) {
			return ""
		}
		candidate := m[1] + "/" + m[2]
		if resolved != "" && resolved != candidate {
			return ""
		}
		resolved = candidate
	}
	return resolved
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

func validRepoPart(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\ \t\r\n")
}

func copySafeHeaders(dst, src http.Header) {
	connectionTokens := map[string]struct{}{}
	for _, val := range src.Values("Connection") {
		for _, token := range strings.Split(val, ",") {
			if t := http.CanonicalHeaderKey(strings.TrimSpace(token)); t != "" {
				connectionTokens[t] = struct{}{}
			}
		}
	}

	for key, values := range src {
		canon := http.CanonicalHeaderKey(key)
		if _, skip := hopByHopHeaders[canon]; skip {
			continue
		}
		if _, skip := connectionTokens[canon]; skip {
			continue
		}
		for _, v := range values {
			dst.Add(key, v)
		}
	}
}
