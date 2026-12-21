package main_test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "ap-gateway")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ap-gateway failed: %v\n%s", err, out)
	}
	return bin
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitHealthy(t *testing.T, addr string, stderr *strings.Builder) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://%s/health", addr))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("unexpected status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("gateway /health did not become ready on %s: %v\nstderr: %s", addr, lastErr, stderr.String())
}

func TestApGatewayCLIUsageAndUnknownSubcommand(t *testing.T) {
	bin := buildBinary(t)

	out, err := exec.Command(bin, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("--help failed: %v\n%s", err, out)
	}
	for _, sub := range []string{"model", "preview", "mcp", "egress"} {
		if !strings.Contains(string(out), sub) {
			t.Fatalf("--help output missing %q: %s", sub, out)
		}
	}

	out, err = exec.Command(bin).CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit with no subcommand, got 0: %s", out)
	}

	out, err = exec.Command(bin, "nonexistent").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for unknown subcommand, got 0: %s", out)
	}
	if !strings.Contains(string(out), "unknown gateway subcommand") {
		t.Fatalf("expected unknown subcommand message, got: %s", out)
	}
}

func TestApGatewayMCPAndEgressSubcommandsServeHealthAndDrain(t *testing.T) {
	bin := buildBinary(t)
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer broker.Close()

	cases := []struct {
		subcmd string
		env    func(addr string) []string
	}{
		{
			subcmd: "mcp",
			env: func(addr string) []string {
				return []string{
					"MCP_LISTEN_ADDR=" + addr,
					"MCP_BROKER_URL=" + broker.URL,
					"MCP_BROKER_TOKEN=" + strings.Repeat("a", 64),
				}
			},
		},
		{
			subcmd: "egress",
			env: func(addr string) []string {
				return []string{
					"EGRESS_LISTEN_ADDR=" + addr,
					"EGRESS_BROKER_URL=" + broker.URL,
					"EGRESS_BROKER_TOKEN=" + strings.Repeat("b", 64),
					"EGRESS_ALLOWED_HOSTS=api.github.com",
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.subcmd, func(t *testing.T) {
			addr := freeTCPAddr(t)
			var stderr strings.Builder
			cmd := exec.Command(bin, tc.subcmd)
			cmd.Env = append(os.Environ(), tc.env(addr)...)
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("start %s failed: %v", tc.subcmd, err)
			}
			waitHealthy(t, addr, &stderr)

			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("SIGTERM %s failed: %v", tc.subcmd, err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s exited with error on SIGTERM: %v\nstderr: %s", tc.subcmd, err, stderr.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("%s did not shut down within 5s after SIGTERM", tc.subcmd)
			}
		})
	}
}

func TestApGatewayModelSubcommandRejectsMissingTokenFile(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "model")
	cmd.Env = append(os.Environ(), "GATEWAY_TOKEN_FILE="+filepath.Join(t.TempDir(), "missing.token"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected model subcommand to fail without token file, got 0: %s", out)
	}
}
