package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/speedshop/agent-plane/gateways/egress"
)

func main() {
	listenAddr := strings.TrimSpace(os.Getenv("EGRESS_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8081"
	}

	var allowedHosts []string
	if raw := strings.TrimSpace(os.Getenv("EGRESS_ALLOWED_HOSTS")); raw != "" {
		for _, h := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				allowedHosts = append(allowedHosts, trimmed)
			}
		}
	}

	h, err := egress.NewHandler(egress.Config{
		BrokerURL:    os.Getenv("EGRESS_BROKER_URL"),
		BrokerToken:  os.Getenv("EGRESS_BROKER_TOKEN"),
		UpstreamURL:  os.Getenv("EGRESS_UPSTREAM_URL"),
		AllowedHosts: allowedHosts,
	})
	if err != nil {
		log.Fatalf("egress proxy configuration error: %v", err)
	}

	ln, err := listen(listenAddr)
	if err != nil {
		log.Fatalf("egress proxy listen error: %v", err)
	}

	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("egress proxy listening on %s", listenAddr)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("egress proxy serve error: %v", err)
	}
}

func listen(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "unix://") {
		sock := strings.TrimPrefix(addr, "unix://")
		_ = os.Remove(sock)
		return net.Listen("unix", sock)
	}
	return net.Listen("tcp", addr)
}
