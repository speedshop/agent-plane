package main

import (
	"log"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/egress"
	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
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

	if err := gwhttp.ServeWithGracefulShutdown(listenAddr, h, "egress proxy"); err != nil {
		log.Fatal(err)
	}
}
