package egress

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

// Run starts the egress gateway HTTP proxy until interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	listenAddr := strings.TrimSpace(os.Getenv("EGRESS_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8081"
	}

	h, err := NewHandler(Config{
		BrokerURL:   os.Getenv("EGRESS_BROKER_URL"),
		BrokerToken: os.Getenv("EGRESS_BROKER_TOKEN"),
	})
	if err != nil {
		return fmt.Errorf("egress proxy configuration error: %w", err)
	}

	return gwhttp.ServeWithGracefulShutdown(listenAddr, h, "egress proxy")
}
