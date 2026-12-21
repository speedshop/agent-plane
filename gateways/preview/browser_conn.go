package preview

import (
	"context"
	"net"
	"net/http"
	"time"
)

const browserWriteTimeout = 15 * time.Second

type browserConnKey struct{}

type browserListener struct{ net.Listener }

func (l browserListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return browserConn{Conn: conn, writeTimeout: browserWriteTimeout}, nil
}

type browserConn struct {
	net.Conn
	writeTimeout time.Duration
}

func (c browserConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		return n, err
	}
	return n, c.SetWriteDeadline(time.Time{})
}

func browserServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, browserConnKey{}, conn)
		},
	}
}
