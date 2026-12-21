package preview

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

func privateCookie(name string) bool {
	return strings.EqualFold(name, viewerCookie) || strings.EqualFold(name, "CF_Authorization")
}

func forwardAppCookies(req *http.Request, prefix string) {
	cookies := req.Cookies()
	req.Header.Del("Cookie")
	for _, cookie := range cookies {
		name, ok := strings.CutPrefix(cookie.Name, prefix)
		if ok && name != "" && !privateCookie(name) {
			cookie.Name = name
			req.AddCookie(cookie)
		}
	}
}

func wrapAppCookies(header http.Header, prefix, requestPath string) {
	lines := header.Values("Set-Cookie")
	header.Del("Set-Cookie")
	for _, line := range lines {
		cookie, err := http.ParseSetCookie(line)
		if err != nil || privateCookie(cookie.Name) || cookie.Valid() != nil || !rootCookieScope(line, requestPath) {
			continue
		}
		cookie.Name = prefix + cookie.Name
		cookie.Path = "/"
		cookie.Secure = true
		header.Add("Set-Cookie", cookie.String())
	}
}

func rootCookieScope(line, requestPath string) bool {
	_, attrs, _ := strings.Cut(line, ";")
	rootPath := false
	for attr := range strings.SplitSeq(attrs, ";") {
		name, value, _ := strings.Cut(attr, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "domain":
			return false
		case "path":
			if strings.TrimSpace(value) != "/" {
				return false
			}
			rootPath = true
		}
	}
	return rootPath || strings.LastIndexByte(requestPath, '/') <= 0
}

func allowedBrowserHeader(name string) bool {
	switch name {
	case "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language",
		"Cache-Control", "Pragma", "Content-Type", "Content-Encoding", "Content-Language", "Content-Range", "Cookie",
		"Expect", "If-Match", "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Range",
		"Origin", "Referer", "User-Agent", "Dnt", "Sec-Gpc", "Upgrade-Insecure-Requests", "Last-Event-Id",
		"Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User",
		"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
		"Connection", "Upgrade", "Sec-Websocket-Key", "Sec-Websocket-Version", "Sec-Websocket-Protocol", "Sec-Websocket-Extensions",
		"Turbo-Frame", "Turbo-Visit", "X-Csrf-Token", "X-Requested-With", "X-Turbo-Request-Id":
		return true
	}
	return false
}

func websocketUpgrade(header http.Header) bool {
	upgrade := header.Get("Upgrade")
	return len(upgrade) == len("websocket") && strings.EqualFold(upgrade, "websocket") &&
		httpguts.HeaderValuesContainsToken(header.Values("Connection"), "Upgrade")
}

func setPreviewHeaders(header http.Header) {
	header.Set("Cache-Control", "private, no-store")
	header.Set("Referrer-Policy", "same-origin")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
}

type finalResponseWriter struct{ http.ResponseWriter }

func (w finalResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w finalResponseWriter) WriteHeader(status int) {
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
	}
}

type trailerlessTransport struct{ *http.Transport }

func (t trailerlessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	final := *res
	final.Trailer = nil
	return &final, nil
}

func (b *browser) proxy(w http.ResponseWriter, r *http.Request, id string, routeCtx context.Context, dial func(context.Context) (net.Conn, error)) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conn, _ := ctx.Value(browserConnKey{}).(net.Conn)
	closed := make(chan struct{})
	stop := context.AfterFunc(routeCtx, func() {
		cancel()
		if conn != nil {
			conn.Close()
		}
		close(closed)
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()

	prefix := "__Host-ap-app-" + id + "-"
	proxy := httputil.ReverseProxy{
		Transport: trailerlessTransport{&http.Transport{
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 64 << 10,
			ResponseHeaderTimeout:  30 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dial(ctx)
			},
		}},
		Rewrite: func(p *httputil.ProxyRequest) {
			req := p.Out
			req.URL.Scheme = "http"
			req.URL.Host = "sandbox.invalid"
			req.Host = p.In.Host
			req.Trailer = nil
			forwardAppCookies(req, prefix)
			for name := range req.Header {
				if !allowedBrowserHeader(name) {
					delete(req.Header, name)
				}
			}
			req.Header.Set("X-Forwarded-Host", req.Host)
			req.Header.Set("X-Forwarded-Proto", b.scheme)
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode < 100 {
				return errors.New("invalid upstream status")
			}
			if res.StatusCode == http.StatusSwitchingProtocols {
				if !websocketUpgrade(r.Header) || !websocketUpgrade(res.Header) {
					return errors.New("unexpected protocol upgrade")
				}
				for _, value := range res.Header.Values("Connection") {
					for name := range strings.SplitSeq(value, ",") {
						res.Header.Del(strings.TrimSpace(name))
					}
				}
				res.Header.Set("Connection", "Upgrade")
				res.Header.Set("Upgrade", "websocket")
			}
			wrapAppCookies(res.Header, prefix, r.URL.EscapedPath())
			for _, key := range []string{"Alt-Svc", "Clear-Site-Data", "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control", "Report-To", "Reporting-Endpoints", "Service-Worker-Allowed", "Strict-Transport-Security", "Trailer"} {
				res.Header.Del(key)
			}
			setPreviewHeaders(res.Header)
			res.Header.Add("Content-Security-Policy", "frame-ancestors 'none'")
			return nil
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			setPreviewHeaders(w.Header())
			http.Error(w, "The preview server is unavailable", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(finalResponseWriter{w}, r.WithContext(ctx))
}
