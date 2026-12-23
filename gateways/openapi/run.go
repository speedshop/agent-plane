package openapi

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

// Run starts the OpenAPI-to-MCP Streamable HTTP adapter server until interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	listenAddr := strings.TrimSpace(os.Getenv("OPENAPI_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8444"
	}

	configPath := strings.TrimSpace(os.Getenv("OPENAPI_CONFIG_PATH"))
	if configPath == "" {
		return fmt.Errorf("OPENAPI_CONFIG_PATH is required")
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("reading OPENAPI_CONFIG_PATH: %w", err)
	}
	var fileCfg FileConfig
	if err := json.Unmarshal(raw, &fileCfg); err != nil {
		return fmt.Errorf("parsing OPENAPI_CONFIG_PATH: %w", err)
	}

	h, err := NewHandler(Config{Specs: fileCfg.Specs})
	if err != nil {
		return fmt.Errorf("openapi adapter configuration error: %w", err)
	}

	return gwhttp.ServeWithGracefulShutdown(listenAddr, h, "openapi mcp adapter")
}
