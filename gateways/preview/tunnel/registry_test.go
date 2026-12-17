package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

const (
	testHost = "lab"
	testID   = "0123456789abcdef0123456789abcdef"
)

type fixture struct {
	registry *Registry
	listener net.Listener
	client   *tls.Config
	key      ed25519.PrivateKey
	lease    string
	expires  time.Time
}

func newFixture(t *testing.T, lifetime time.Duration, issue func(*fixture, context.Context, string) (string, error)) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gateway := testCert(t, x509.ExtKeyUsageServerAuth, serverName, "wrong.internal")
	runtime := testCert(t, x509.ExtKeyUsageClientAuth)
	root := x509.NewCertPool()
	root.AddCert(gateway.Leaf)
	dir, err := os.MkdirTemp("/tmp", "ap-preview-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "tunnel"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	now := time.Now()
	f := &fixture{
		listener: listener,
		client: &tls.Config{
			RootCAs: root, ServerName: serverName, NextProtos: []string{protocol},
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{runtime},
		},
		key: key, expires: now.Add(lifetime).Truncate(time.Second),
	}
	f.lease = signedJSON(t, key, "ap-preview+jwt", leaseFields(now.Unix(), f.expires.Unix()))
	f.registry, err = NewRegistry(Config{
		RuntimeLeaf: runtime.Leaf, GatewayCertificate: gateway, BrokerPublicKey: pub, HostID: testHost,
		Pulse: func(ctx context.Context, lease string) (string, error) {
			if issue != nil {
				return issue(f, ctx, lease)
			}
			return f.signedPulse(t, lease, 15*time.Second), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.registry.Serve(listener) }()
	t.Cleanup(func() {
		if err := f.registry.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("Serve did not stop")
		}
	})
	return f
}

func testCert(t *testing.T, usage x509.ExtKeyUsage, names ...string) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func leaseFields(iat, exp int64) map[string]any {
	return map[string]any{
		"aud": testHost, "jti": testID, "sub": strings.Repeat("a", 32), "session_id": strings.Repeat("b", 32),
		"project": "demo", "compartment": "test", "port": 3000, "audience": "operator", "iat": iat, "exp": exp,
	}
}

func signedJSON(t *testing.T, key ed25519.PrivateKey, typ string, claims any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return signedRaw(key, `{"alg":"EdDSA","typ":"`+typ+`"}`, string(payload))
}

func signedRaw(key ed25519.PrivateKey, header, payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	msg := enc([]byte(header)) + "." + enc([]byte(payload))
	return msg + "." + enc(ed25519.Sign(key, []byte(msg)))
}

func (f *fixture) signedPulse(t *testing.T, lease string, duration time.Duration) string {
	now := time.Now()
	hash := sha256.Sum256([]byte(lease))
	return signedJSON(t, f.key, "ap-preview-pulse+jwt", map[string]any{
		"aud": testHost, "sub": testID, "lease_sha256": hex.EncodeToString(hash[:]), "iat": now.Unix(),
		"exp": minTime(now.Add(duration), f.expires).Unix(),
	})
}

func TestIssueTimeWaitsForRegistrationAndRenewal(t *testing.T) {
	issued := make(chan int64, 4)
	f := newFixture(t, time.Minute, func(f *fixture, _ context.Context, lease string) (string, error) {
		iat := time.Now().Unix() + 1
		issued <- iat
		hash := sha256.Sum256([]byte(lease))
		return signedJSON(t, f.key, "ap-preview-pulse+jwt", map[string]any{
			"aud": testHost, "sub": testID, "lease_sha256": hex.EncodeToString(hash[:]), "iat": iat, "exp": iat + 12,
		}), nil
	})
	start := time.Now().Unix() + 1
	f.lease = signedJSON(t, f.key, "ap-preview+jwt", leaseFields(start, f.expires.Unix()))
	delivered := make(chan int64, 1)
	f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pulse" {
			echo(w, r)
			return
		}
		delivered <- time.Now().Unix()
		w.WriteHeader(http.StatusNoContent)
	}))
	if issuedAt := <-issued; issuedAt <= start || time.Now().Unix() < issuedAt {
		t.Fatal("authorized before issue time")
	}
	select {
	case at := <-delivered:
		if at < <-issued {
			t.Fatal("renewed early")
		}
	case <-time.After(7 * time.Second):
		t.Fatal("nearby future pulse dropped")
	}
}

func TestIssueTimeWaitRespectsCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	_, err := verifyCurrent(ctx, func(now time.Time) (int, error) {
		return 0, lifetime(now, now.Unix()+2, now.Unix()+50, 3600)
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected deadline result: %v", err)
	}
}

func (f *fixture) connect(t *testing.T, config *tls.Config) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("unix", f.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return tls.Client(raw, config)
}

func (f *fixture) connectRuntime(t *testing.T) *tls.Conn {
	t.Helper()
	c := f.connect(t, f.client)
	if err := writeFrame(c, f.lease); err != nil {
		t.Fatal(err)
	}
	pulse, err := readFrame(c, maxPulseBytes)
	if err != nil {
		t.Fatalf("read initial pulse: %v", err)
	}
	pub := f.key.Public().(ed25519.PublicKey)
	claims, err := verifyLease(f.lease, pub, testHost, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPulse(pulse, pub, testHost, f.lease, claims, time.Now()); err != nil {
		t.Fatalf("verify initial pulse: %v", err)
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fixture) startRuntime(t *testing.T, handler http.Handler) net.Conn {
	t.Helper()
	return f.startRuntimeWithServer(t, &http2.Server{MaxConcurrentStreams: 10}, handler)
}

func (f *fixture) startRuntimeWithServer(t *testing.T, server *http2.Server, handler http.Handler) net.Conn {
	t.Helper()
	c := f.connectRuntime(t)
	go server.ServeConn(c, &http2.ServeConnOpts{Handler: handler})
	return c.NetConn()
}

func dialRoute(t *testing.T, r *Registry) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for {
		c, err := r.Dial(ctx, testID)
		if err == nil {
			t.Cleanup(func() { c.Close() })
			return c
		}
		if !errors.Is(err, ErrRouteUnavailable) || ctx.Err() != nil {
			t.Fatalf("Dial: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func echo(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/stream" || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	var buf [64]byte
	for {
		n, err := r.Body.Read(buf[:])
		if n != 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
		if err != nil {
			return
		}
	}
}

func TestRegistryFirstDialWaitsForHTTP2(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Minute, nil)
	c := f.connectRuntime(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	if _, err := f.registry.Dial(ctx, testID); !errors.Is(err, context.DeadlineExceeded) {
		cancel()
		t.Fatalf("dial before HTTP/2 startup: %v", err)
	}
	cancel()
	go func() {
		time.Sleep(30 * time.Millisecond)
		(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(echo)})
	}()
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	stream, err := f.registry.Dial(ctx, testID)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	stream.Close()
}

func TestRegistryDuplexAndStreamLimit(t *testing.T) {
	t.Parallel()
	closed := make(chan struct{}, maxStreams)
	f := newFixture(t, time.Minute, nil)
	f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		echo(w, r)
		closed <- struct{}{}
	}))
	c := dialRoute(t, f.registry)
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline = %v", err)
	}
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, message := range []string{"GET / HTTP/1.1\r\nHost: demo\r\n\r\n", "more bytes after reading"} {
		if _, err := io.WriteString(c, message); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(message))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != message {
			t.Fatalf("echo = %q, %v", got, err)
		}
	}
	for i := 1; i < 8; i++ {
		dialRoute(t, f.registry)
	}
	if _, err := f.registry.Dial(t.Context(), testID); !errors.Is(err, ErrStreamLimit) {
		t.Fatalf("stream over limit: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("closing gateway stream did not close upload at runtime")
	}
	dialRoute(t, f.registry)
}

func TestRegistryQueuesAtHTTP2StreamLimit(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Minute, nil)
	f.startRuntimeWithServer(t, &http2.Server{MaxConcurrentStreams: 1}, http.HandlerFunc(echo))
	first := dialRoute(t, f.registry).(*stream)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	opened := make(chan error, 1)
	go func() {
		c, err := f.registry.Dial(ctx, testID)
		if c != nil {
			c.Close()
		}
		opened <- err
	}()
	for first.route.client.State().StreamsPending == 0 {
		select {
		case err := <-opened:
			t.Fatalf("dial returned before HTTP/2 slot was available: %v", err)
		case <-ctx.Done():
			t.Fatal("dial did not wait for an HTTP/2 slot")
		case <-time.After(time.Millisecond):
		}
	}
	first.Close()
	select {
	case err := <-opened:
		if err != nil {
			t.Fatalf("queued dial: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("queued dial did not finish")
	}
}

func TestRegistryCloseResetsFlowControlledStream(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Minute, nil)
	stalled := make(chan struct{})
	reset := make(chan struct{})
	var count atomic.Int32
	f.startRuntimeWithServer(t, &http2.Server{
		MaxConcurrentStreams: 10, MaxUploadBufferPerStream: 16 << 10,
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) != 1 {
			echo(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if _, err := io.ReadFull(r.Body, make([]byte, 1)); err != nil {
			return
		}
		close(stalled)
		<-r.Context().Done()
		close(reset)
	}))
	c := dialRoute(t, f.registry)
	if err := c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Write(make([]byte, 1<<20)); n < 16<<10 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("upload did not stall after sending a stream window: %d bytes, %v", n, err)
	}
	select {
	case <-stalled:
	case <-time.After(time.Second):
		t.Fatal("runtime did not start reading the upload")
	}
	c.Close()
	select {
	case <-reset:
	case <-time.After(time.Second):
		t.Fatal("closing gateway stream did not reset the stalled HTTP/2 stream")
	}
	requireEcho(t, dialRoute(t, f.registry))
}

func TestRegistryReservesDownloadWindowAcrossStreams(t *testing.T) {
	t.Parallel()
	f := newFixture(t, time.Minute, nil)
	const blocked = 7
	var count atomic.Int32
	fill := make(chan struct{})
	filled := make(chan error, blocked)
	f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) > blocked {
			echo(w, r)
			return
		}
		controller := http.NewResponseController(w)
		if _, err := w.Write(make([]byte, 4<<10)); err != nil {
			filled <- err
			return
		}
		if err := controller.Flush(); err != nil {
			filled <- err
			return
		}
		select {
		case <-fill:
		case <-r.Context().Done():
			return
		}
		_, err := w.Write(make([]byte, downloadWindow))
		if err == nil {
			err = controller.Flush()
		}
		filled <- err
		<-r.Context().Done()
	}))
	for range blocked {
		c := dialRoute(t, f.registry)
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	close(fill)
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for range blocked {
		select {
		case err := <-filled:
			if err != nil {
				t.Fatalf("fill stream download window: %v", err)
			}
		case <-deadline.C:
			t.Fatal("unread downloads exhausted the connection window")
		}
	}
	requireEcho(t, dialRoute(t, f.registry))
}

func requireEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	want := []byte("preview")
	if _, err := c.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func TestRegistryRejectsExpiredRouteOnIO(t *testing.T) {
	t.Parallel()
	for _, clock := range []string{"wall", "monotonic"} {
		for _, operation := range []string{"dial", "read", "write"} {
			t.Run(clock+"/"+operation, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, time.Minute, nil)
				f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.WriteString(w, "buffered")
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}))
				c := dialRoute(t, f.registry).(*stream)
				if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				c.route.expiryMu.Lock()
				if clock == "wall" {
					c.route.expiry.wall = time.Now().Add(-time.Second).Round(0)
				} else {
					c.route.expiry.deadline = time.Now().Add(-time.Second)
				}
				c.route.expiryMu.Unlock()
				var err error
				var n int
				switch operation {
				case "dial":
					var opened net.Conn
					opened, err = f.registry.Dial(t.Context(), testID)
					if opened != nil {
						opened.Close()
						t.Fatal("dial opened a stream after expiry")
					}
				case "read":
					n, err = c.Read(make([]byte, 1))
				case "write":
					n, err = c.Write([]byte("expired"))
				}
				if n != 0 || !errors.Is(err, ErrRouteUnavailable) {
					t.Fatalf("%s after expiry: %d bytes, %v", operation, n, err)
				}
				requireRouteClosed(t, f.registry, c, time.Second)
			})
		}
	}
}

func TestRegistryRejectsPeerLeaseAndDuplicate(t *testing.T) {
	t.Parallel()
	var issued atomic.Int32
	f := newFixture(t, time.Minute, func(f *fixture, _ context.Context, lease string) (string, error) {
		issued.Add(1)
		return f.signedPulse(t, lease, 15*time.Second), nil
	})
	for name, change := range map[string]func(*tls.Config){
		"unpinned":       func(c *tls.Config) { c.Certificates = []tls.Certificate{testCert(t, x509.ExtKeyUsageClientAuth)} },
		"no certificate": func(c *tls.Config) { c.Certificates = nil },
		"wrong name":     func(c *tls.Config) { c.ServerName = "wrong.internal" },
		"no ALPN":        func(c *tls.Config) { c.NextProtos = nil },
	} {
		t.Run(name, func(t *testing.T) {
			config := f.client.Clone()
			change(config)
			c := f.connect(t, config)
			if err := writeFrame(c, f.lease); err == nil {
				if _, err := readFrame(c, maxPulseBytes); err == nil {
					t.Fatal("unauthenticated client got a pulse")
				} else if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
					t.Fatal("unauthenticated client timed out instead of disconnecting")
				}
			}
		})
	}
	t.Run("oversize frame", func(t *testing.T) {
		c := f.connect(t, f.client)
		var frame [4]byte
		binary.BigEndian.PutUint32(frame[:], maxLeaseBytes+1)
		if _, err := c.Write(frame[:]); err != nil {
			t.Fatal(err)
		}
		requireRefusal(t, c)
	})
	t.Run("expired lease", func(t *testing.T) {
		c := f.connect(t, f.client)
		now := time.Now().Unix()
		lease := signedJSON(t, f.key, "ap-preview+jwt", leaseFields(now-100, now-1))
		if err := writeFrame(c, lease); err != nil {
			t.Fatal(err)
		}
		requireRefusal(t, c)
	})
	f.startRuntime(t, http.HandlerFunc(echo))
	dialRoute(t, f.registry)
	c := f.connect(t, f.client)
	if err := writeFrame(c, f.lease); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, c)
	if got := issued.Load(); got != 1 {
		t.Fatalf("Broker called %d times, want 1", got)
	}
	dialRoute(t, f.registry)
}

func requireRefusal(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := readFrame(c, maxPulseBytes); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("registration not refused promptly: %v", err)
	}
}

func TestRegistryExpiryAndDisconnect(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"lease expiry", "pulse expiry", "disconnect"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lifetime, pulseLifetime := time.Minute, 15*time.Second
			switch name {
			case "lease expiry":
				lifetime = 2 * time.Second
			case "pulse expiry":
				pulseLifetime = 2 * time.Second
			}
			f := newFixture(t, lifetime, func(f *fixture, _ context.Context, lease string) (string, error) {
				return f.signedPulse(t, lease, pulseLifetime), nil
			})
			raw := f.startRuntime(t, http.HandlerFunc(echo))
			c := dialRoute(t, f.registry)
			if name == "disconnect" {
				raw.Close()
			}
			requireRouteClosed(t, f.registry, c, 3*time.Second)
		})
	}
}

func TestRegistryReconnectRequiresFreshPulse(t *testing.T) {
	t.Parallel()
	var issued atomic.Int32
	f := newFixture(t, time.Minute, func(f *fixture, _ context.Context, lease string) (string, error) {
		if issued.Add(1) > 2 {
			return "", errors.New("revoked")
		}
		return f.signedPulse(t, lease, 15*time.Second), nil
	})
	var previousOpen func(context.Context) (net.Conn, error)
	for range 2 {
		raw := f.startRuntime(t, http.HandlerFunc(echo))
		stream := dialRoute(t, f.registry)
		routeCtx, open := f.registry.Lookup(testID)
		if routeCtx == nil || open == nil || routeCtx.Err() != nil {
			t.Fatal("active route not available for browser lookup")
		}
		if previousOpen != nil {
			if conn, err := previousOpen(t.Context()); !errors.Is(err, ErrRouteUnavailable) {
				if conn != nil {
					conn.Close()
				}
				t.Fatalf("old browser lookup admitted a stream to the replacement connection: %v", err)
			}
		}
		previousOpen = open
		raw.Close()
		requireRouteClosed(t, f.registry, stream, time.Second)
		select {
		case <-routeCtx.Done():
		case <-time.After(time.Second):
			t.Fatal("browser route context remained active after disconnect")
		}
		deadline := time.Now().Add(time.Second)
		for {
			f.registry.mu.Lock()
			removed := f.registry.routes[testID] == nil
			f.registry.mu.Unlock()
			if removed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("disconnected route was not removed")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	c := f.connect(t, f.client)
	if err := writeFrame(c, f.lease); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, c)
	if calls := issued.Load(); calls != 3 {
		t.Fatalf("Broker called %d times, want one call per TLS registration", calls)
	}
}

func TestRegistryRefreshThenRevoke(t *testing.T) {
	t.Parallel()
	var issued atomic.Int32
	pulses := make(chan string, 1)
	f := newFixture(t, time.Minute, func(f *fixture, _ context.Context, lease string) (string, error) {
		if issued.Add(1) > 2 {
			return "", errors.New("revoked")
		}
		return f.signedPulse(t, lease, 7*time.Second), nil
	})
	f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/pulse" {
			echo(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxPulseBytes+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pulses <- string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	c := dialRoute(t, f.registry)
	for i := 1; i < 8; i++ {
		dialRoute(t, f.registry)
	}
	select {
	case token := <-pulses:
		pub := f.key.Public().(ed25519.PublicKey)
		claims, err := verifyLease(f.lease, pub, testHost, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyPulse(token, pub, testHost, f.lease, claims, time.Now()); err != nil {
			t.Fatalf("refresh pulse: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("runtime did not receive refresh")
	}
	requireRouteClosed(t, f.registry, c, 6*time.Second)
	if got := issued.Load(); got != 3 {
		t.Fatalf("route closed before Broker revoked it: %d callbacks", got)
	}
}

func TestRegistryRevokeClosesRouteWithinTwoSeconds(t *testing.T) {
	t.Parallel()
	var revoked atomic.Bool
	f := newFixture(t, time.Minute, func(f *fixture, _ context.Context, lease string) (string, error) {
		if revoked.Load() {
			return "", errors.New("revoked")
		}
		return f.signedPulse(t, lease, 7*time.Second), nil
	})
	f.startRuntime(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/pulse" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		echo(w, r)
	}))
	c := dialRoute(t, f.registry)
	revoked.Store(true)
	requireRouteClosed(t, f.registry, c, 2*time.Second)
}

func requireRouteClosed(t *testing.T, r *Registry, c net.Conn, within time.Duration) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(within)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, ErrRouteUnavailable) {
		t.Fatalf("active preview stream was not canceled: %v", err)
	}
	if _, err := c.Write([]byte("blocked")); !errors.Is(err, ErrRouteUnavailable) {
		t.Fatalf("write after closure: %v", err)
	}
	if _, err := r.Dial(t.Context(), testID); !errors.Is(err, ErrRouteUnavailable) {
		t.Fatalf("dial after closure: %v", err)
	}
}
