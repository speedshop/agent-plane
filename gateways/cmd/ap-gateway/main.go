package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/speedshop/agent-plane/gateways/egress"
	"github.com/speedshop/agent-plane/gateways/graphql"
	"github.com/speedshop/agent-plane/gateways/mcp"
	"github.com/speedshop/agent-plane/gateways/model"
	"github.com/speedshop/agent-plane/gateways/openapi"
	"github.com/speedshop/agent-plane/gateways/preview"
	"github.com/speedshop/agent-plane/gateways/stdio"
)

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: ap-gateway <model|preview|mcp|egress|openapi|stdio|graphql> [args...]")
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcmd {
	case "model":
		err = model.Run(args)
	case "preview":
		err = preview.Run(args)
	case "mcp":
		err = mcp.Run(args)
	case "egress":
		err = egress.Run(args)
	case "openapi":
		err = openapi.Run(args)
	case "stdio":
		err = stdio.Run(args)
	case "graphql":
		err = graphql.Run(args)
	case "-h", "--help", "help":
		usage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown gateway subcommand %q\n", subcmd)
		usage(os.Stderr)
		os.Exit(2)
	}

	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
}
