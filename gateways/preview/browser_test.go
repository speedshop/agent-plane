package preview

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const id = "a371643f87a34977a21de8309349d232"
const other = "11111111111111111111111111111111"
const suffix = ".localhost:19451"
const site = "http://" + id + suffix

type fixtures struct {
	ctx      context.Context
	revoke   context.CancelFunc
	requests chan *http.Request
	app      func(net.Conn, *http.Request)
	wrapDial func(net.Conn) net.Conn
}

func (f *fixtures) Lookup(route string) (context.Context, func(context.Context) (net.Conn, error)) {
	if f.ctx.Err() != nil || route != id && route != other {
		return nil, nil
	}
	return f.ctx, f.dial
}

func (f *fixtures) dial(_ context.Context) (net.Conn, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		server.SetDeadline(time.Now().Add(3 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		if f.app != nil {
			f.app(server, req)
			return
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		f.requests <- req
		io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: app=abc; HttpOnly; Path=/; SameSite=Lax\r\nSet-Cookie: expired=; Path=/; Max-Age=0\r\nSet-Cookie: default_path=abc\r\nSet-Cookie: scoped=abc; Path=/forms\r\nSet-Cookie: duplicate_path=abc; Path=/forms; Path=/\r\nSet-Cookie: other=attack; Domain=localhost; Path=/\r\nSet-Cookie: CF_Authorization=stolen; Path=/\r\nSet-Cookie: "+viewerCookie+"=stolen; Secure; Path=/\r\nAlt-Svc: h3=\":8888\"\r\nCache-Control: public\r\n\r\nhello")
	}()
	if f.wrapDial != nil {
		client = f.wrapDial(client)
	}
	return client, nil
}

func setup(t *testing.T) (*browser, *fixtures, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, revoke := context.WithCancel(t.Context())
	routes := &fixtures{ctx: ctx, revoke: revoke, requests: make(chan *http.Request, 8)}
	b, err := newBrowser("http://localhost:19451", public, routes)
	if err != nil {
		t.Fatal(err)
	}
	return b, routes, key
}

func request(method, path string, cookie *http.Cookie) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Host = id + suffix
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return req
}

func perform(t *testing.T, b *browser, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("got %d, want %d", w.Code, status)
	}
	return w
}

func challenge(t *testing.T, b *browser, key ed25519.PrivateKey) (*http.Cookie, string) {
	t.Helper()
	w := perform(t, b, request("GET", "/", nil), 401)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != viewerCookie || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatal("expected private host-only cookie")
	}
	cmd := regexp.MustCompile("ap preview login " + id + " ([a-f0-9]{64})").FindStringSubmatch(w.Body.String())
	if len(cmd) != 2 {
		t.Fatal("no challenge")
	}
	if _, err := hex.DecodeString(cmd[1]); err != nil {
		t.Fatal(err)
	}
	signed := ed25519.Sign(key, []byte("ap-preview-view-v1\n"+site+"\n"+cmd[1]))
	return cookies[0], base64.RawURLEncoding.EncodeToString(signed)
}

func TestPendingChallengesArePerRouteAndReused(t *testing.T) {
	b, _, key := setup(t)
	first, proof := challenge(t, b, key)
	for range maxPendingPerRoute - 1 {
		perform(t, b, request("GET", "/", nil), http.StatusUnauthorized)
	}
	perform(t, b, request("GET", "/", nil), http.StatusTooManyRequests)
	refresh := perform(t, b, request("GET", "/", first), http.StatusUnauthorized)
	if got := refresh.Result().Cookies()[0]; got.Value != first.Value || !got.Expires.Equal(first.Expires) {
		t.Fatal("refresh rotated or extended a live challenge")
	}

	otherHost := other + suffix
	otherOrigin := "http://" + otherHost
	req := request("GET", "/", nil)
	req.Host = otherHost
	second := perform(t, b, req, http.StatusUnauthorized)
	cmd := regexp.MustCompile("ap preview login " + other + " ([a-f0-9]{64})").FindStringSubmatch(second.Body.String())
	if len(cmd) != 2 {
		t.Fatal("no challenge for the other route")
	}
	signed := ed25519.Sign(key, []byte("ap-preview-view-v1\n"+otherOrigin+"\n"+cmd[1]))
	submit := submitProof(second.Result().Cookies()[0], base64.RawURLEncoding.EncodeToString(signed))
	submit.Host = otherHost
	submit.Header.Set("Origin", otherOrigin)
	perform(t, b, submit, http.StatusSeeOther)

	viewer := perform(t, b, submitProof(first, proof), http.StatusSeeOther).Result().Cookies()[0]
	perform(t, b, request("GET", "/", nil), http.StatusUnauthorized)
	perform(t, b, submitProof(viewer, proof), http.StatusForbidden)
	perform(t, b, request("GET", "/", viewer), http.StatusOK)
}

func submitProof(cookie *http.Cookie, proof string) *http.Request {
	body := url.Values{"proof": {proof}}.Encode()
	req := httptest.NewRequest("POST", loginPath, strings.NewReader(body))
	req.Host = id + suffix
	req.AddCookie(cookie)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", site)
	return req
}

func TestLoginBoundToBrowserAndOrigin(t *testing.T) {
	b, fixture, key := setup(t)
	cookie, proof := challenge(t, b, key)
	wrong, _ := challenge(t, b, key)
	perform(t, b, submitProof(wrong, proof), 403)
	cross := submitProof(cookie, proof)
	cross.Header.Set("Origin", "http://"+other+suffix)
	perform(t, b, cross, 403)
	result := perform(t, b, submitProof(cookie, proof), 303).Result()
	viewer := result.Cookies()[0]
	if viewer.Value == cookie.Value || result.Header.Get("Location") != "/" {
		t.Fatal("sign-in did not rotate the credential")
	}
	perform(t, b, submitProof(cookie, proof), 403)
	cross = request("GET", "/", viewer)
	cross.Host = other + suffix
	perform(t, b, cross, 401)
	cross.Host = "elsewhere.invalid"
	perform(t, b, cross, 404)
	for _, test := range []struct{ method, header, value string }{
		{"GET", "Upgrade", "websocket"}, {"GET", "Service-Worker", "script"}, {"POST", "Origin", "null"},
		{"GET", "Sec-Fetch-Site", "same-site"}, {"GET", "Origin", "https://elsewhere.invalid"},
	} {
		r := request(test.method, "/app", viewer)
		r.Header.Set(test.header, test.value)
		perform(t, b, r, 403)
	}
	fixture.revoke()
	perform(t, b, request("GET", "/", viewer), 404)
	if len(fixture.requests) != 0 {
		t.Fatal("an unauthorized request reached the app")
	}
}

func TestAppAndGatewayCredentialsStaySeparate(t *testing.T) {
	b, fixture, key := setup(t)
	cookie, proof := challenge(t, b, key)
	viewer := perform(t, b, submitProof(cookie, proof), 303).Result().Cookies()[0]
	landing := perform(t, b, request("GET", "/", viewer), 200).Result().Cookies()
	<-fixture.requests
	if len(landing) != 3 || landing[0].Name != "__Host-ap-app-"+id+"-app" || landing[2].Name != "__Host-ap-app-"+id+"-default_path" {
		t.Fatalf("expected wrapped app cookies, including a root default path: %v", landing)
	}
	req := httptest.NewRequest("POST", "/forms/submit?b=c", strings.NewReader("name=preview&authenticity_token=form-token"))
	req.Host = id + suffix
	req.AddCookie(viewer)
	req.AddCookie(landing[0])
	for name, value := range map[string]string{
		"__Host-ap-app-" + other + "-app": "private-sibling",
		"app":                             "private-unwrapped", "org-session": "private-parent-domain", "CF_Authorization": "private-ingress",
		"__Host-ap-app-" + id + "-" + viewerCookie: "private-forged-viewer",
	} {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "Cf-Access-Jwt-Assertion", "Tailscale-User-Login", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-User", "X-Auth-Request-Access-Token", "X-Remote-User", "X-Client-Cert", "Forwarded"} {
		req.Header.Set(name, "private")
	}
	req.Header.Set("Connection", "If-None-Match")
	req.Header.Set("If-None-Match", "private-hop-by-hop")
	appHeaders := map[string]string{
		"Accept": "text/vnd.turbo-stream.html, text/html", "Accept-Language": "en-US", "Content-Type": "application/x-www-form-urlencoded",
		"Origin": site, "Referer": site + "/forms/new", "Sec-Fetch-Site": "same-origin", "Turbo-Frame": "form",
		"X-CSRF-Token": "ajax-token", "X-Requested-With": "XMLHttpRequest", "X-Turbo-Request-ID": "request-1",
	}
	for name, value := range appHeaders {
		req.Header.Set(name, value)
	}
	w := perform(t, b, req, 200)
	if w.Body.String() != "hello" || w.Header().Get("Alt-Svc") != "" || w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("unexpected app response")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != "__Host-ap-app-"+id+"-app" || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode ||
		cookies[1].Name != "__Host-ap-app-"+id+"-expired" || cookies[1].MaxAge != -1 {
		t.Fatalf("unexpected Set-Cookie: %v", cookies)
	}
	for _, cookie := range cookies {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatalf("unsafe Set-Cookie: %v", cookie)
		}
	}
	got := <-fixture.requests
	if got.Method != "POST" || got.RequestURI != "/forms/submit?b=c" || got.Host != id+suffix || got.Header.Get("Cookie") != "app=abc" || got.Header.Get("X-Forwarded-Proto") != "http" || got.Header.Get("X-Forwarded-Host") != got.Host {
		t.Fatal("unexpected upstream target or cookies")
	}
	if data, err := io.ReadAll(got.Body); err != nil || string(data) != "name=preview&authenticity_token=form-token" {
		t.Fatalf("unexpected form body: %q, %v", data, err)
	}
	for name, value := range appHeaders {
		if got.Header.Get(name) != value {
			t.Errorf("app header %s = %q, want %q", name, got.Header.Get(name), value)
		}
	}
	for _, values := range got.Header {
		for _, v := range values {
			if strings.Contains(v, "private") || strings.Contains(v, viewer.Value) {
				t.Fatal("private header reached app")
			}
		}
	}
}

func TestLoginExpiryAndConfiguration(t *testing.T) {
	b, fixture, key := setup(t)
	for _, origin := range []string{"http://example.org", "http://localhost:0", "https://*.example.org", "https://127.0.0.1", "https://example.org/path", "http://localhost:8123/"} {
		if _, err := newBrowser(origin, b.operator, fixture); err == nil {
			t.Fatalf("accepted %s", origin)
		}
	}
	cookie, proof := challenge(t, b, key)
	b.mu.Lock()
	entries := b.pending[challengeRoute{id: id, ctx: fixture.ctx}]
	pending := entries[cookie.Value]
	pending.expires = time.Now().Add(-time.Second)
	entries[cookie.Value] = pending
	b.mu.Unlock()
	perform(t, b, submitProof(cookie, proof), 403)
}
