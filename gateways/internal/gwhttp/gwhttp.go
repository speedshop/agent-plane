package gwhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const idTokenPrefix = "ap_id_"

// HopByHopHeaders lists RFC 9110 hop-by-hop headers that must never be
// forwarded across a proxy hop.
var HopByHopHeaders = map[string]struct{}{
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

// NoRedirect is an http.Client CheckRedirect callback that prevents following
// HTTP redirects.
func NoRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// ConfigureBrokerClient parses a broker URL (either unix:///abs/path or
// http(s)://host[:port][/base]) and returns the normalized base URL together
// with an *http.Client (using override when non-nil).
func ConfigureBrokerClient(rawURL string, override *http.Client, timeout time.Duration) (string, *http.Client, error) {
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
				ResponseHeaderTimeout: timeout,
			}
			client = &http.Client{
				Transport:     transport,
				Timeout:       timeout,
				CheckRedirect: NoRedirect,
			}
		}
		return "http://localhost", client, nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", nil, fmt.Errorf("invalid broker URL: %q", rawURL)
	}
	basePath := strings.TrimRight(parsed.Path, "/")
	base := fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, basePath)

	client := override
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:                 nil,
				ResponseHeaderTimeout: timeout,
			},
			CheckRedirect: NoRedirect,
		}
	}
	return base, client, nil
}

// NewBrokerClient builds a hardened *http.Client (no compression, no
// keep-alives, 16 KiB response header cap, NoRedirect) that dials unixSocket
// when non-empty. Pass timeout == 0 for streaming clients that should not abort
// long-lived responses after reading headers.
func NewBrokerClient(unixSocket string, timeout, responseHeaderTimeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16384,
		DisableKeepAlives:      true,
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  responseHeaderTimeout,
	}
	if unixSocket != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", unixSocket)
		}
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: NoRedirect,
	}
}

// TokenExchangeError describes a failed Broker /v1/tokens/exchange call.
type TokenExchangeError struct {
	// Kind is one of "marshal", "request", "unreachable", "read", "http", "invalid_json".
	Kind       string
	StatusCode int
	BrokerCode string
}

func (e *TokenExchangeError) Error() string {
	if e.Kind == "http" {
		return fmt.Sprintf("broker_http_%d", e.StatusCode)
	}
	return e.Kind
}

// BrokerTokenExchangeResult holds the dual-principal broker token and optional
// authoritative session ID returned by Broker POST /v1/tokens/exchange.
type BrokerTokenExchangeResult struct {
	Token     string
	SessionID string
}

// ExchangeBrokerToken exchanges a caller session/MCP token for a dual-principal
// ap_id_ broker token via POST /v1/tokens/exchange.
func ExchangeBrokerToken(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	serviceToken string,
	callerToken string,
	maxRespBytes int64,
) (string, *TokenExchangeError) {
	res, err := ExchangeBrokerTokenWithMeta(ctx, client, endpoint, serviceToken, callerToken, maxRespBytes)
	if err != nil {
		return "", err
	}
	return res.Token, nil
}

// ExchangeBrokerTokenWithMeta exchanges a caller session/MCP token for a
// dual-principal ap_id_ broker token and returns the session ID when present.
func ExchangeBrokerTokenWithMeta(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	serviceToken string,
	callerToken string,
	maxRespBytes int64,
) (BrokerTokenExchangeResult, *TokenExchangeError) {
	payload, err := json.Marshal(map[string]string{
		"session_token":   callerToken,
		"target_audience": "broker",
	})
	if err != nil {
		return BrokerTokenExchangeResult{}, &TokenExchangeError{Kind: "marshal"}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return BrokerTokenExchangeResult{}, &TokenExchangeError{Kind: "request"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+serviceToken)

	resp, err := client.Do(req)
	if err != nil {
		return BrokerTokenExchangeResult{}, &TokenExchangeError{Kind: "unreachable"}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil || int64(len(body)) > maxRespBytes {
		return BrokerTokenExchangeResult{}, &TokenExchangeError{Kind: "read"}
	}

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errPayload)
		return BrokerTokenExchangeResult{}, &TokenExchangeError{
			Kind:       "http",
			StatusCode: resp.StatusCode,
			BrokerCode: errPayload.Error,
		}
	}

	var parsed struct {
		Token     string `json:"token"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || !strings.HasPrefix(parsed.Token, idTokenPrefix) {
		return BrokerTokenExchangeResult{}, &TokenExchangeError{Kind: "invalid_json"}
	}
	return BrokerTokenExchangeResult{
		Token:     parsed.Token,
		SessionID: strings.TrimSpace(parsed.SessionID),
	}, nil
}

// CopySafeHeaders copies headers from src into dst, stripping standard
// hop-by-hop headers as well as any headers nominated by Connection.
func CopySafeHeaders(dst, src http.Header) {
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
		if _, skip := HopByHopHeaders[canon]; skip {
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

// WriteHealthOK writes a 200 OK JSON health check response.
func WriteHealthOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// Listen binds either a unix domain socket (when addr starts with "unix://",
// removing any stale socket file first) or a TCP address.
func Listen(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "unix://") {
		sock := strings.TrimPrefix(addr, "unix://")
		_ = os.Remove(sock)
		return net.Listen("unix", sock)
	}
	return net.Listen("tcp", addr)
}

// ServeWithGracefulShutdown binds addr, serves handler, and shuts down cleanly
// on SIGINT or SIGTERM.
func ServeWithGracefulShutdown(addr string, handler http.Handler, name string) error {
	ln, err := Listen(addr)
	if err != nil {
		return fmt.Errorf("%s listen error: %w", name, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("%s listening on %s", name, addr)
	return Drain(func() error { return srv.Serve(ln) }, srv)
}

func Drain(serve func() error, server *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- serve() }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		deadline, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return server.Shutdown(deadline)
	}
}
