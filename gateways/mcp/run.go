package mcp

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

// Run starts the MCP gateway HTTP server until interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	listenAddr := strings.TrimSpace(os.Getenv("MCP_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8082"
	}

	h, err := NewHandler(Config{
		BrokerURL:   os.Getenv("MCP_BROKER_URL"),
		BrokerToken: os.Getenv("MCP_BROKER_TOKEN"),
	})
	if err != nil {
		return fmt.Errorf("mcp gateway configuration error: %w", err)
	}

	return gwhttp.ServeWithGracefulShutdown(listenAddr, h, "mcp gateway")
}
