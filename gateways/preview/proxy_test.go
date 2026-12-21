package preview

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"
)

const switchingProtocols = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: preview\r\n\r\n"

func authenticatedViewer(t *testing.T, b *browser, key ed25519.PrivateKey) *http.Cookie {
	t.Helper()
	cookie, proof := challenge(t, b, key)
	return perform(t, b, submitProof(cookie, proof), http.StatusSeeOther).Result().Cookies()[0]
}

type multiStatusRecorder struct {
	*httptest.ResponseRecorder
	statuses []int
}

func (w *multiStatusRecorder) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
	if status >= 200 || status == 101 {
		w.ResponseRecorder.WriteHeader(status)
	}
}

func TestProxySuppressesInformationalResponses(t *testing.T) {
	for _, test := range []struct {
		name, final string
		status      int
	}{
		{"final response", "HTTP/1.1 200 OK\r\nCache-Control: public\r\nReferrer-Policy: unsafe-url\r\nX-Content-Type-Options: bogus\r\nX-Frame-Options: SAMEORIGIN\r\n" +
			"CDN-Cache-Control: public\r\nCloudflare-CDN-Cache-Control: public\r\nSurrogate-Control: max-age=3600\r\nContent-Length: 5\r\n\r\nhello", 200},
		{"upstream failure", "", 502},
		{"invalid status", "HTTP/1.1 099 Invalid\r\nContent-Length: 5\r\n\r\nhello", 502},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, fixture, key := setup(t)
			fixture.app = func(conn net.Conn, _ *http.Request) {
				io.WriteString(conn, "HTTP/1.1 103 Early Hints\r\nSet-Cookie: early=one\r\nLink: </early>; rel=preload\r\n\r\n"+
					"HTTP/1.1 102 Processing\r\nX-Intermediate: two\r\n\r\n"+test.final)
			}
			viewer := authenticatedViewer(t, b, key)
			w := &multiStatusRecorder{ResponseRecorder: httptest.NewRecorder()}
			b.ServeHTTP(w, request("GET", "/", viewer))
			if !reflect.DeepEqual(w.statuses, []int{test.status}) {
				t.Fatalf("statuses = %v, want only %d", w.statuses, test.status)
			}
			for name, want := range map[string]string{
				"Cache-Control": "private, no-store", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
			} {
				if got := w.Result().Header.Values(name); !reflect.DeepEqual(got, []string{want}) {
					t.Errorf("%s = %v, want only %q", name, got, want)
				}
			}
			for _, name := range []string{"Set-Cookie", "Link", "X-Intermediate", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control"} {
				if w.Result().Header.Get(name) != "" {
					t.Errorf("unexpected field %q reached the final response", name)
				}
			}
			if test.status == 200 && w.Body.String() != "hello" {
				t.Fatalf("final body = %q", w.Body.String())
			}
		})
	}
}

func TestProxySuppressesResponseTrailers(t *testing.T) {
	for _, announced := range []bool{true, false} {
		name := "undeclared"
		if announced {
			name = "declared"
		}
		t.Run(name, func(t *testing.T) {
			b, fixture, key := setup(t)
			fixture.app = func(conn net.Conn, _ *http.Request) {
				header := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
				if announced {
					header += "Trailer: Set-Cookie, X-App-Trailer\r\n"
				}
				io.WriteString(conn, header+"\r\n5\r\nhello\r\n0\r\nSet-Cookie: trailer=one\r\nX-App-Trailer: two\r\n\r\n")
			}
			w := perform(t, b, request("GET", "/", authenticatedViewer(t, b, key)), 200)
			if w.Body.String() != "hello" || w.Result().Header.Get("Trailer") != "" || len(w.Result().Trailer) != 0 {
				t.Fatalf("unexpected body or trailers: %q, header %v, trailers %v", w.Body.String(), w.Result().Header, w.Result().Trailer)
			}
		})
	}
}

type observedConn struct {
	net.Conn
	onWrite func()
	onClose func()
}

func (c observedConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	return c.Conn.Write(p)
}

func (c observedConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

func TestProxyRejectsUnexpectedUpgradeAndReleasesStream(t *testing.T) {
	b, fixture, key := setup(t)
	slots := make(chan struct{}, 1)
	fixture.wrapDial = func(conn net.Conn) net.Conn {
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			return conn
		}
		return observedConn{Conn: conn, onClose: sync.OnceFunc(func() { <-slots })}
	}
	fixture.app = func(conn net.Conn, r *http.Request) {
		if r.URL.Path == "/unexpected" {
			io.WriteString(conn, switchingProtocols)
			io.Copy(io.Discard, conn)
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}
	viewer := authenticatedViewer(t, b, key)
	for range 2 {
		perform(t, b, request("GET", "/unexpected", viewer), 502)
		if len(slots) != 0 {
			t.Fatal("unexpected 101 retained the upstream stream")
		}
	}
	perform(t, b, request("GET", "/", viewer), 200)
}

type singleConnListener struct {
	net.Conn
	closed chan struct{}
	accept sync.Once
	close  sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.accept.Do(func() { conn = l.Conn })
	if conn != nil {
		return conn, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *singleConnListener) Addr() net.Addr { return l.Conn.LocalAddr() }
func (l *singleConnListener) Close() error {
	l.close.Do(func() { close(l.closed) })
	return nil
}

func waitForSignal(t *testing.T, signal <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func TestRouteCancellationClosesStalledBrowserPeer(t *testing.T) {
	for _, name := range []string{"HTTP streaming", "WebSocket"} {
		t.Run(name, func(t *testing.T) {
			b, fixture, key := setup(t)
			send := make(chan struct{})
			appRequest := make(chan *http.Request, 1)
			fixture.app = func(conn net.Conn, r *http.Request) {
				appRequest <- r
				response := "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
				data := "d\r\ndata: hello\n\n\r\n"
				if name == "WebSocket" {
					response = switchingProtocols
					data = "\x81\x05hello"
				}
				if _, err := io.WriteString(conn, response); err != nil {
					return
				}
				select {
				case <-send:
					io.WriteString(conn, data)
					io.Copy(io.Discard, conn)
				case <-fixture.ctx.Done():
				}
			}
			viewer := authenticatedViewer(t, b, key)
			peer, ingress := net.Pipe()
			t.Cleanup(func() { peer.Close(); ingress.Close() })
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			writes := make(chan struct{}, 8)
			closed := make(chan struct{})
			listener := &singleConnListener{closed: make(chan struct{}), Conn: observedConn{Conn: ingress,
				onWrite: func() { writes <- struct{}{} }, onClose: sync.OnceFunc(func() { close(closed) }),
			}}
			finished := make(chan struct{})
			server := browserServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(finished)
				b.ServeHTTP(w, r)
			}))
			t.Cleanup(func() { server.Close() })
			go server.Serve(browserListener{listener})

			req, err := http.NewRequestWithContext(t.Context(), "GET", site, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(viewer)
			want := 200
			if name == "WebSocket" {
				want = 101
				req.Header.Set("Origin", site)
				req.Header.Set("Connection", "keep-alive, Upgrade")
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("the sample nonce")))
				req.Header.Set("Sec-WebSocket-Version", "13")
				req.Header.Set("Sec-WebSocket-Protocol", "preview")
			}
			if err := req.Write(peer); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(peer), req)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != want {
				t.Fatalf("status = %d, want %d", response.StatusCode, want)
			}
			if got := response.Header.Get("Cache-Control"); got != "private, no-store" {
				t.Fatalf("Cache-Control = %q", got)
			}
			if name == "WebSocket" {
				r := <-appRequest
				for _, header := range []string{"Upgrade", "Origin", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol"} {
					if r.Header.Get(header) != req.Header.Get(header) {
						t.Errorf("WebSocket request header %q was not forwarded", header)
					}
				}
				if response.Header.Get("Sec-WebSocket-Protocol") != "preview" {
					t.Fatal("WebSocket response subprotocol was not forwarded")
				}
			}
			waitForSignal(t, writes, "initial response was not written")
			close(send)
			waitForSignal(t, writes, "proxy never blocked writing to the non-reading peer")
			fixture.revoke()
			waitForSignal(t, closed, "route cancellation did not close the browser socket")
			waitForSignal(t, finished, "route cancellation did not release the browser handler")
		})
	}
}

func TestBrowserWriteTimeoutBoundsStallNotConnectionLifetime(t *testing.T) {
	peer, ingress := net.Pipe()
	defer peer.Close()
	defer ingress.Close()
	const limit = 40 * time.Millisecond
	conn := browserConn{Conn: ingress, writeTimeout: limit}
	read := make(chan error, 1)
	go func() {
		_, err := io.CopyN(io.Discard, peer, 2)
		read <- err
	}()
	for range 2 {
		if _, err := io.WriteString(conn, "a"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * limit)
	}
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	_, err := io.WriteString(conn, "blocked")
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled Write error = %v, want timeout", err)
	}
}
