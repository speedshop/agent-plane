package preview

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const viewerCookie = "__Host-ap-view"
const loginPath = "/.agent-plane/login"

var routeID = regexp.MustCompile("^[a-f0-9]{32}$")
var hostname = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

type routes interface {
	Lookup(string) (context.Context, func(context.Context) (net.Conn, error))
}

type viewer struct {
	route   string
	expires time.Time
}

type pendingChallenge struct {
	value   string
	expires time.Time
}

type challengeRoute struct {
	id  string
	ctx context.Context
}

const maxPendingPerRoute = 32

type browser struct {
	scheme   string
	suffix   string
	operator ed25519.PublicKey
	routes   routes

	mu      sync.Mutex
	viewers map[string]viewer
	pending map[challengeRoute]map[string]pendingChallenge
}

func newBrowser(origin string, key ed25519.PublicKey, registry routes) (*browser, error) {
	invalid := errors.New("invalid preview origin or viewer configuration")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme+"://"+u.Host != origin || len(key) != ed25519.PublicKeySize || registry == nil {
		return nil, invalid
	}
	host := u.Hostname()
	if len(host) > 220 || strings.HasSuffix(u.Host, ":") {
		return nil, invalid
	}
	for _, label := range strings.Split(host, ".") {
		if !hostname.MatchString(label) {
			return nil, invalid
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.Itoa(int(n)) != port || u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
			return nil, invalid
		}
	}
	local := u.Scheme == "http" && host == "localhost" && u.Port() != ""
	remote := u.Scheme == "https" && strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost") && net.ParseIP(host) == nil
	if !local && !remote {
		return nil, invalid
	}
	return &browser{scheme: u.Scheme, suffix: "." + u.Host, operator: key, routes: registry,
		viewers: make(map[string]viewer), pending: make(map[challengeRoute]map[string]pendingChallenge)}, nil
}

func (b *browser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutSuffix(r.Host, b.suffix)
	if !ok || !routeID.MatchString(id) || r.URL.IsAbs() || !strings.HasPrefix(r.RequestURI, "/") {
		http.Error(w, "Preview unavailable", http.StatusNotFound)
		return
	}
	routeCtx, dial := b.routes.Lookup(id)
	if routeCtx == nil {
		http.Error(w, "Preview unavailable", http.StatusNotFound)
		return
	}
	route := challengeRoute{id: id, ctx: routeCtx}
	origin := b.scheme + "://" + r.Host
	origins := r.Header.Values("Origin")
	upgrade := r.Header.Get("Upgrade")
	requireOrigin := r.Method != "GET" && r.Method != "HEAD" || upgrade != ""
	site := r.Header.Get("Sec-Fetch-Site")
	if (requireOrigin || len(origins) > 0) && (len(origins) != 1 || origins[0] != origin) ||
		(site == "same-site" || site == "cross-site") && r.Header.Get("Sec-Fetch-Mode") != "navigate" ||
		r.Header.Get("Service-Worker") != "" || r.Header.Get("Sec-Fetch-Dest") == "serviceworker" ||
		upgrade != "" && !strings.EqualFold(upgrade, "websocket") || r.Method == "CONNECT" || r.Method == "TRACE" {
		http.Error(w, "Request not allowed", http.StatusForbidden)
		return
	}
	cookies := r.CookiesNamed(viewerCookie)
	var token string
	if len(cookies) == 1 {
		token = cookies[0].Value
	}
	if r.URL.Path == loginPath && r.Method == "POST" {
		setPreviewHeaders(w.Header())
		b.login(w, r, route, origin, token)
		return
	}
	b.mu.Lock()
	v := b.viewers[token]
	b.mu.Unlock()
	if v.route != id || !time.Now().Before(v.expires) {
		setPreviewHeaders(w.Header())
		if r.Method != "GET" || upgrade != "" || (r.Header.Get("Sec-Fetch-Dest") != "" && r.Header.Get("Sec-Fetch-Dest") != "document") {
			http.Error(w, "Sign in to the preview first", http.StatusUnauthorized)
			return
		}
		b.challenge(w, route, token)
		return
	}
	if r.URL.Path == loginPath {
		setPreviewHeaders(w.Header())
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	b.proxy(w, r, id, routeCtx, dial)
}

func randomToken() string {
	var data [32]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

func setViewerCookie(w http.ResponseWriter, token string, expiry time.Time) {
	http.SetCookie(w, &http.Cookie{Name: viewerCookie, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Expires: expiry})
}

func (b *browser) issueViewer(w http.ResponseWriter, v viewer) bool {
	token := randomToken()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.viewers) >= 1024 {
		now := time.Now()
		for k, entry := range b.viewers {
			if !now.Before(entry.expires) {
				delete(b.viewers, k)
			}
		}
		if len(b.viewers) >= 1024 {
			return false
		}
	}
	b.viewers[token] = v
	setViewerCookie(w, token, v.expires)
	return true
}

func (b *browser) issueChallenge(route challengeRoute, token string) (string, pendingChallenge) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if route.ctx.Err() != nil {
		return "", pendingChallenge{}
	}
	entries := b.pending[route]
	if entries == nil {
		entries = make(map[string]pendingChallenge)
		b.pending[route] = entries
		context.AfterFunc(route.ctx, func() {
			b.mu.Lock()
			delete(b.pending, route)
			b.mu.Unlock()
		})
	}
	now := time.Now()
	for k, entry := range entries {
		if !now.Before(entry.expires) {
			delete(entries, k)
		}
	}
	if entry, ok := entries[token]; ok {
		return token, entry
	}
	if len(entries) >= maxPendingPerRoute {
		return "", pendingChallenge{}
	}
	token = randomToken()
	entry := pendingChallenge{value: randomToken(), expires: now.Add(2 * time.Minute)}
	entries[token] = entry
	return token, entry
}

func (b *browser) challenge(w http.ResponseWriter, route challengeRoute, token string) {
	token, pending := b.issueChallenge(route, token)
	if token == "" {
		if route.ctx.Err() != nil {
			http.Error(w, "Preview unavailable", http.StatusNotFound)
		} else {
			http.Error(w, "Too many sign-in requests", http.StatusTooManyRequests)
		}
		return
	}
	setViewerCookie(w, token, pending.expires)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.WriteHeader(http.StatusUnauthorized)
	if err := loginPage.Execute(w, struct{ ID, Challenge string }{route.id, pending.value}); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (b *browser) login(w http.ResponseWriter, r *http.Request, route challengeRoute, origin, token string) {
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm) != 1 || len(r.PostForm["proof"]) != 1 {
		http.Error(w, "Invalid sign-in response", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	entries := b.pending[route]
	pending := entries[token]
	delete(entries, token)
	b.mu.Unlock()
	proof, err := base64.RawURLEncoding.Strict().DecodeString(r.PostForm.Get("proof"))
	message := "ap-preview-view-v1\n" + origin + "\n" + pending.value
	if route.ctx.Err() != nil || !time.Now().Before(pending.expires) || err != nil || !ed25519.Verify(b.operator, []byte(message), proof) {
		http.Error(w, "Invalid or expired response. Open the preview again for a new challenge.", http.StatusForbidden)
		return
	}
	if !b.issueViewer(w, viewer{route: route.id, expires: time.Now().Add(time.Hour)}) {
		http.Error(w, "Too many viewers", http.StatusTooManyRequests)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
