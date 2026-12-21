package preview_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSelfSignedCert(t *testing.T, dir, certName, keyName string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "preview-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, certName), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if keyName != "" {
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(dir, keyName), keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeEd25519Pub(t *testing.T, path string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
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

func TestPreviewGatewayTCPAndHTTPBrokerMode(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ap-gateway")
	build := exec.Command("go", "build", "-o", bin, "../cmd/ap-gateway")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pulse":"ok"}`))
	}))
	defer broker.Close()

	cfgDir := t.TempDir()
	sockDir := t.TempDir()
	writeSelfSignedCert(t, cfgDir, "server.pem", "server.key")
	writeSelfSignedCert(t, cfgDir, "client.pem", "")
	writeEd25519Pub(t, filepath.Join(cfgDir, "broker.pem"))
	writeEd25519Pub(t, filepath.Join(cfgDir, "operator.pem"))

	settingsJSON, err := json.Marshal(map[string]string{
		"origin":  "https://preview.speedshop.co",
		"host_id": "homelab-work-vm",
		"token":   strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "settings.json"), settingsJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	browserAddr := freeTCPAddr(t)
	tunnelAddr := freeTCPAddr(t)

	var stderr strings.Builder
	cmd := exec.Command(
		bin,
		"preview",
		"-config", cfgDir,
		"-sockets", sockDir,
		"-browser-addr", browserAddr,
		"-tunnel-addr", tunnelAddr,
		"-broker-url", broker.URL,
	)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start preview gateway: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://%s/health", browserAddr))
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
	t.Fatalf("preview gateway /health did not become ready on %s: %v\nstderr: %s", browserAddr, lastErr, stderr.String())
}
