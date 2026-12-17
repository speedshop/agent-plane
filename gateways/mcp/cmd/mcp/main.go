package main

import (
	"log"
	"os"
	"strings"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
	"github.com/speedshop/agent-plane/gateways/mcp"
)

func main() {
	listenAddr := strings.TrimSpace(os.Getenv("MCP_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8082"
	}

	h, err := mcp.NewHandler(mcp.Config{
		BrokerURL:   os.Getenv("MCP_BROKER_URL"),
		BrokerToken: os.Getenv("MCP_BROKER_TOKEN"),
	})
	if err != nil {
		log.Fatalf("mcp gateway configuration error: %v", err)
	}

	if err := gwhttp.ServeWithGracefulShutdown(listenAddr, h, "mcp gateway"); err != nil {
		log.Fatal(err)
	}
}
