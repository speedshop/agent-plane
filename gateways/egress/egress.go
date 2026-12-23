package egress

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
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
