package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	serverName       = "preview.internal"
	protocol         = "ap-preview/1"
	maxHandshakes    = 8
	maxRoutes        = 64
	maxStreams       = 8
	downloadWindow   = 64 << 10
	handshakeTimeout = 5 * time.Second
	streamTimeout    = 5 * time.Second
	pulseInterval    = 1 * time.Second
	pulseTimeout     = 3 * time.Second
)

var (
	ErrRouteUnavailable = errors.New("preview route unavailable")
	ErrStreamLimit      = errors.New("preview stream limit reached")
)

type Config struct {
	RuntimeLeaf        *x509.Certificate
	GatewayCertificate tls.Certificate
	BrokerPublicKey    ed25519.PublicKey
	HostID             string
	Pulse              func(ctx context.Context, lease string) (string, error)
}

type Registry struct {
	config    Config
	tlsConfig *tls.Config
	h2        *http2.Transport
	ctx       context.Context
	cancel    context.CancelCauseFunc

	mu       sync.Mutex
	listener net.Listener
	routes   map[string]*route
}

type route struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	conn    net.Conn
	ready   chan struct{}
	client  *http2.ClientConn
	streams chan struct{}

	expiryMu sync.Mutex
	expiry   routeExpiry
}

type routeExpiry struct {
	wall     time.Time
	deadline time.Time
}

func (e routeExpiry) expired(now time.Time) bool {
	return !e.wall.IsZero() && (!now.Before(e.wall) || !now.Before(e.deadline))
}

func NewRegistry(cfg Config) (*Registry, error) {
	if cfg.RuntimeLeaf == nil || len(cfg.RuntimeLeaf.Raw) == 0 ||
		len(cfg.GatewayCertificate.Certificate) == 0 || cfg.GatewayCertificate.PrivateKey == nil ||
		len(cfg.BrokerPublicKey) != ed25519.PublicKeySize || strings.TrimSpace(cfg.HostID) == "" || cfg.Pulse == nil {
		return nil, errors.New("incomplete preview tunnel configuration")
	}
	pin := bytes.Clone(cfg.RuntimeLeaf.Raw)
	cfg.BrokerPublicKey = bytes.Clone(cfg.BrokerPublicKey)
	tlsConfig := &tls.Config{
		Certificates:           []tls.Certificate{cfg.GatewayCertificate},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		NextProtos:             []string{protocol},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.ServerName != serverName || state.NegotiatedProtocol != protocol || len(state.PeerCertificates) == 0 {
				return errors.New("invalid preview TLS peer")
			}
			leaf := state.PeerCertificates[0]
			now := time.Now()
			if !bytes.Equal(leaf.Raw, pin) || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
				return errors.New("invalid preview runtime certificate")
			}
			return nil
		},
	}
	h2, err := http2.ConfigureTransports(&http.Transport{
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
		HTTP2: &http.HTTP2Config{
			StrictMaxConcurrentRequests:   true,
			MaxReadFrameSize:              16 << 10,
			MaxReceiveBufferPerConnection: (maxStreams + 1) * downloadWindow,
			MaxReceiveBufferPerStream:     downloadWindow,
			WriteByteTimeout:              pulseTimeout,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("configure preview HTTP/2: %w", err)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	return &Registry{
		config: cfg, tlsConfig: tlsConfig, h2: h2, ctx: ctx, cancel: cancel,
		routes: make(map[string]*route),
	}, nil
}

func (r *Registry) Active(id string) bool {
	ctx, _ := r.Lookup(id)
	return ctx != nil
}

func (r *Registry) Lookup(id string) (context.Context, func(context.Context) (net.Conn, error)) {
	r.mu.Lock()
	rt := r.routes[id]
	r.mu.Unlock()
	if rt != nil && rt.availability() == nil {
		select {
		case <-rt.ready:
			return rt.ctx, rt.open
		default:
		}
	}
	return nil, nil
}

func (r *Registry) Serve(listener net.Listener) error {
	switch listener.Addr().Network() {
	case "unix", "tcp", "tcp4", "tcp6":
	default:
		return errors.New("preview tunnel requires a Unix or TCP stream listener")
	}
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		return net.ErrClosed
	}
	if r.listener != nil {
		r.mu.Unlock()
		return errors.New("preview tunnel is already serving")
	}
	r.listener = listener
	r.mu.Unlock()
	defer r.Close()

	handshakes := make(chan struct{}, maxHandshakes)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case handshakes <- struct{}{}:
			go r.register(conn, sync.OnceFunc(func() { <-handshakes }))
		default:
			conn.Close()
		}
	}
}

func (r *Registry) Close() error {
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		return nil
	}
	r.cancel(net.ErrClosed)
	listener := r.listener
	r.mu.Unlock()
	if listener != nil {
		if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
	return nil
}

func (r *Registry) register(raw net.Conn, releaseHandshake func()) {
	defer releaseHandshake()
	defer raw.Close()
	ctx, cancel := context.WithCancelCause(r.ctx)
	defer cancel(ErrRouteUnavailable)
	stopClose := context.AfterFunc(ctx, func() { raw.Close() })
	defer stopClose()

	handshakeCtx, endHandshake := context.WithTimeout(ctx, handshakeTimeout)
	defer endHandshake()
	stopHandshake := context.AfterFunc(handshakeCtx, func() { cancel(ErrRouteUnavailable) })
	defer stopHandshake()
	deadline, _ := handshakeCtx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return
	}
	conn := tls.Server(raw, r.tlsConfig)
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		return
	}
	lease, err := readFrame(conn, maxLeaseBytes)
	if err != nil {
		return
	}
	claims, err := verifyCurrent(handshakeCtx, func(now time.Time) (leaseClaims, error) {
		return verifyLease(lease, r.config.BrokerPublicKey, r.config.HostID, now)
	})
	if err != nil {
		return
	}

	rt := &route{ctx: ctx, cancel: cancel, conn: raw, ready: make(chan struct{}), streams: make(chan struct{}, maxStreams)}
	r.mu.Lock()
	if ctx.Err() != nil || len(r.routes) >= maxRoutes || r.routes[claims.ID] != nil {
		r.mu.Unlock()
		return
	}
	r.routes[claims.ID] = rt
	r.mu.Unlock()
	defer func() {
		cancel(ErrRouteUnavailable)
		r.mu.Lock()
		delete(r.routes, claims.ID)
		r.mu.Unlock()
	}()

	initialCtx, endInitial := context.WithDeadline(handshakeCtx, time.Unix(claims.Expires, 0))
	pulse, expires, err := r.pulse(initialCtx, lease, claims)
	endInitial()
	if err != nil || !rt.setExpiry(expires) {
		return
	}
	expiry := expiryTimer(rt, expires.deadline)
	defer func() { expiry.Stop() }()
	if err := writeFrame(conn, pulse); err != nil {
		return
	}
	client, err := r.h2.NewClientConn(&watchedConn{Conn: conn, raw: raw, cancel: cancel})
	if err != nil || client.Ping(handshakeCtx) != nil {
		return
	}
	if err := raw.SetDeadline(time.Time{}); err != nil || !stopHandshake() || handshakeCtx.Err() != nil {
		return
	}
	endHandshake()

	if rt.availability() != nil {
		return
	}
	rt.client = client
	close(rt.ready)
	releaseHandshake()

	tick := time.NewTicker(pulseInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			until, err := r.refresh(rt, lease, claims, expires)
			if err != nil {
				cancel(fmt.Errorf("%w: pulse refresh failed", ErrRouteUnavailable))
				return
			}
			if !expiry.Stop() || !rt.setExpiry(until) {
				return
			}
			expires = until
			expiry = expiryTimer(rt, expires.deadline)
		}
	}
}

func (rt *route) setExpiry(expires routeExpiry) bool {
	rt.expiryMu.Lock()
	defer rt.expiryMu.Unlock()
	now := time.Now()
	if rt.checkExpiryLocked(now) != nil || expires.expired(now) {
		return false
	}
	rt.expiry = expires
	return true
}

func (rt *route) availability() error {
	rt.expiryMu.Lock()
	defer rt.expiryMu.Unlock()
	return rt.checkExpiryLocked(time.Now())
}

func (rt *route) checkExpiryLocked(now time.Time) error {
	if rt.expiry.expired(now) {
		rt.expire()
	}
	return context.Cause(rt.ctx)
}

func (rt *route) expire() {
	rt.cancel(fmt.Errorf("%w: pulse expired", ErrRouteUnavailable))
}

func expiryTimer(rt *route, deadline time.Time) *time.Timer {
	return time.AfterFunc(time.Until(deadline), rt.expire)
}

func (r *Registry) pulse(ctx context.Context, lease string, claims leaseClaims) (string, routeExpiry, error) {
	if err := ctx.Err(); err != nil {
		return "", routeExpiry{}, err
	}
	pulse, err := r.config.Pulse(ctx, lease)
	if err != nil {
		return "", routeExpiry{}, err
	}
	if err := ctx.Err(); err != nil {
		return "", routeExpiry{}, err
	}
	now := time.Now()
	wall, err := verifyCurrent(ctx, func(at time.Time) (time.Time, error) {
		return verifyPulse(pulse, r.config.BrokerPublicKey, r.config.HostID, lease, claims, at)
	})
	if err != nil {
		return "", routeExpiry{}, err
	}
	return pulse, routeExpiry{wall: wall, deadline: now.Add(wall.Sub(now))}, nil
}

func (r *Registry) refresh(rt *route, lease string, claims leaseClaims, expires routeExpiry) (routeExpiry, error) {
	if err := rt.availability(); err != nil {
		return routeExpiry{}, err
	}
	ctx, cancel := context.WithDeadline(rt.ctx, minTime(expires.deadline, time.Now().Add(pulseTimeout)))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { rt.cancel(ErrRouteUnavailable) })
	defer stop()
	pulse, until, err := r.pulse(ctx, lease, claims)
	if err != nil {
		return routeExpiry{}, err
	}
	if err := rt.availability(); err != nil {
		return routeExpiry{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+serverName+"/v1/pulse", strings.NewReader(pulse))
	if err != nil {
		return routeExpiry{}, err
	}
	response, err := rt.client.RoundTrip(request)
	if err != nil {
		return routeExpiry{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent || !stop() || ctx.Err() != nil {
		return routeExpiry{}, ErrRouteUnavailable
	}
	return until, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func readFrame(reader io.Reader, limit uint32) (string, error) {
	var size [4]byte
	if _, err := io.ReadFull(reader, size[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit {
		return "", errors.New("invalid preview frame length")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(reader, data)
	return string(data), err
}

func writeFrame(writer io.Writer, compact string) error {
	data := make([]byte, 4+len(compact))
	binary.BigEndian.PutUint32(data, uint32(len(compact)))
	copy(data[4:], compact)
	if n, err := writer.Write(data); err != nil {
		return err
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

type watchedConn struct {
	net.Conn
	raw    net.Conn
	cancel context.CancelCauseFunc
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.cancel(fmt.Errorf("%w: tunnel read: %w", ErrRouteUnavailable, err))
	}
	return n, err
}

func (c *watchedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.cancel(fmt.Errorf("%w: tunnel write: %w", ErrRouteUnavailable, err))
	}
	return n, err
}

func (c *watchedConn) Close() error {
	c.cancel(ErrRouteUnavailable)
	return c.raw.Close()
}
