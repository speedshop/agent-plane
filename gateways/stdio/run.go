package stdio

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

// Run starts the allowlisted stdio-to-MCP Streamable HTTP adapter server until interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("stdio", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	listenAddr := strings.TrimSpace(os.Getenv("STDIO_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8445"
	}

	configPath := strings.TrimSpace(os.Getenv("STDIO_CONFIG_PATH"))
	if configPath == "" {
		return fmt.Errorf("STDIO_CONFIG_PATH is required")
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("reading STDIO_CONFIG_PATH: %w", err)
	}
	var fileCfg FileConfig
	if err := json.Unmarshal(raw, &fileCfg); err != nil {
		return fmt.Errorf("parsing STDIO_CONFIG_PATH: %w", err)
	}

	h, err := NewHandler(Config{Servers: fileCfg.Servers})
	if err != nil {
		return fmt.Errorf("stdio adapter configuration error: %w", err)
	}
	defer h.Close()

	return gwhttp.ServeWithGracefulShutdown(listenAddr, h, "stdio mcp adapter")
}
