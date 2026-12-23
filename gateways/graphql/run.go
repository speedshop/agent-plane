package graphql

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

// Run starts the GraphQL-to-MCP Streamable HTTP adapter server until interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("graphql", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	listenAddr := strings.TrimSpace(os.Getenv("GRAPHQL_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8446"
	}

	configPath := strings.TrimSpace(os.Getenv("GRAPHQL_CONFIG_PATH"))
	if configPath == "" {
		return fmt.Errorf("GRAPHQL_CONFIG_PATH is required")
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("reading GRAPHQL_CONFIG_PATH: %w", err)
	}
	var fileCfg FileConfig
	if err := json.Unmarshal(raw, &fileCfg); err != nil {
		return fmt.Errorf("parsing GRAPHQL_CONFIG_PATH: %w", err)
	}

	h, err := NewHandler(Config{Endpoints: fileCfg.Endpoints})
	if err != nil {
		return fmt.Errorf("graphql adapter configuration error: %w", err)
	}

	return gwhttp.ServeWithGracefulShutdown(listenAddr, h, "graphql mcp adapter")
}
