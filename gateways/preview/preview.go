package preview

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
	"github.com/speedshop/agent-plane/gateways/preview/tunnel"
)

type settings struct {
	Origin string `json:"origin"`
	HostID string `json:"host_id"`
	Token  string `json:"token"`
}

type runConfig struct {
	configDir   string
	socketDir   string
	tunnelAddr  string
	browserAddr string
	brokerURL   string
}

// Run parses preview gateway flags and runs the preview gateway until shutdown.
func Run(args []string) error {
	fs := flag.NewFlagSet("preview", flag.ContinueOnError)
	config := fs.String("config", "/config", "preview configuration directory")
	dir := fs.String("sockets", "/tmp", "private socket directory")
	tunnelAddr := fs.String("tunnel-addr", os.Getenv("PREVIEW_TUNNEL_ADDR"), "optional TCP listen address for runtime mTLS tunnels (defaults to unix preview.sock)")
	browserAddr := fs.String("browser-addr", os.Getenv("PREVIEW_BROWSER_ADDR"), "optional TCP listen address for browser HTTP ingress (defaults to unix browser.sock)")
	brokerURL := fs.String("broker-url", os.Getenv("PREVIEW_BROKER_URL"), "optional HTTP(S) base URL for broker pulse (defaults to unix broker.sock)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return runWithConfig(runConfig{
		configDir:   *config,
		socketDir:   *dir,
		tunnelAddr:  strings.TrimSpace(*tunnelAddr),
		browserAddr: strings.TrimSpace(*browserAddr),
		brokerURL:   strings.TrimSpace(*brokerURL),
	})
}

func run(config, dir string) error {
	return runWithConfig(runConfig{configDir: config, socketDir: dir})
}

func runWithConfig(rc runConfig) error {
	var cfg settings
	raw, err := os.ReadFile(filepath.Join(rc.configDir, "settings.json"))
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &cfg) != nil || !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(cfg.Token) {
		return errors.New("invalid preview settings")
	}
	gateway, err := tls.LoadX509KeyPair(filepath.Join(rc.configDir, "server.pem"), filepath.Join(rc.configDir, "server.key"))
	if err != nil {
		return err
	}
	runtime, err := decodePEM(filepath.Join(rc.configDir, "client.pem"), "CERTIFICATE")
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(runtime)
	if err != nil {
		return err
	}
	broker, err := publicKey(filepath.Join(rc.configDir, "broker.pem"))
	if err != nil {
		return err
	}
	operator, err := publicKey(filepath.Join(rc.configDir, "operator.pem"))
	if err != nil {
		return err
	}
	if bytes.Equal(broker, operator) {
		return errors.New("broker and operator keys must differ")
	}

	pulseFn, err := newPulser(rc.brokerURL, filepath.Join(rc.socketDir, "broker.sock"), cfg.Token)
	if err != nil {
		return err
	}
	registry, err := tunnel.NewRegistry(tunnel.Config{RuntimeLeaf: leaf, GatewayCertificate: gateway, BrokerPublicKey: broker,
		HostID: cfg.HostID, Pulse: pulseFn})
	if err != nil {
		return err
	}
	defer registry.Close()
	handler, err := newBrowser(cfg.Origin, operator, registry)
	if err != nil {
		return err
	}
	httpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
			return
		}
		handler.ServeHTTP(w, r)
	})

	var private net.Listener
	if rc.tunnelAddr != "" {
		private, err = net.Listen("tcp", rc.tunnelAddr)
	} else {
		private, err = net.Listen("unix", filepath.Join(rc.socketDir, "preview.sock"))
	}
	if err != nil {
		return err
	}
	defer private.Close()

	var ingress net.Listener
	if rc.browserAddr != "" {
		ingress, err = net.Listen("tcp", rc.browserAddr)
	} else {
		ingress, err = net.Listen("unix", filepath.Join(rc.socketDir, "browser.sock"))
	}
	if err != nil {
		return err
	}
	defer ingress.Close()
	server := browserServer(httpHandler)
	defer server.Close()
	return gwhttp.Drain(func() error {
		stopped := make(chan error, 2)
		go func() { stopped <- registry.Serve(private) }()
		go func() { stopped <- server.Serve(browserListener{ingress}) }()
		return <-stopped
	}, server)
}

func decodePEM(path, kind string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("invalid preview PEM file")
	}
	return block.Bytes, nil
}

func publicKey(path string) (ed25519.PublicKey, error) {
	data, err := decodePEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		return nil, err
	}
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 public key")
	}
	return public, nil
}

func newPulser(brokerURL, socket, token string) (func(context.Context, string) (string, error), error) {
	var transport *http.Transport
	var targetURL string
	if brokerURL != "" {
		parsed, err := url.Parse(brokerURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, errors.New("invalid preview broker URL")
		}
		targetURL = strings.TrimRight(brokerURL, "/") + "/v1/previews/pulse"
		transport = &http.Transport{
			DisableCompression:     true,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16384,
			ResponseHeaderTimeout:  3 * time.Second,
		}
	} else {
		targetURL = "http://localhost/v1/previews/pulse"
		transport = &http.Transport{
			DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: 3 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
		}
	}
	return func(ctx context.Context, lease string) (string, error) {
		payload, err := json.Marshal(map[string]string{"lease": lease})
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response, err := transport.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return "", errors.New("preview not authorized")
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
		if err != nil {
			return "", err
		}
		var answer struct {
			Pulse string `json:"pulse"`
		}
		if len(data) > 8192 || json.Unmarshal(data, &answer) != nil || answer.Pulse == "" {
			return "", errors.New("invalid preview pulse reply")
		}
		return answer.Pulse, nil
	}, nil
}
