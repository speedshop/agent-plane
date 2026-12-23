package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var forbiddenHTTP = map[string]string{
	"DefaultClient":    "default Go http.DefaultClient is forbidden in gateways (use configured broker/gateway client)",
	"DefaultTransport": "default Go http.DefaultTransport is forbidden in gateways (use configured transport)",
	"Get":              "default Go http.Get is forbidden in gateways (use configured broker/gateway client)",
	"Post":             "default Go http.Post is forbidden in gateways (use configured broker/gateway client)",
	"PostForm":         "default Go http.PostForm is forbidden in gateways (use configured broker/gateway client)",
	"Head":             "default Go http.Head is forbidden in gateways (use configured broker/gateway client)",
}

var forbiddenNet = map[string]string{
	"Dial":        "raw net.Dial is forbidden in gateways (use configured transport)",
	"DialTimeout": "raw net.DialTimeout is forbidden in gateways (use configured transport)",
}

func main() {
	roots := []string{"gateways/cmd", "gateways/model", "gateways/mcp", "gateways/egress", "gateways/openapi", "gateways/stdio", "gateways/graphql"}
	fset := token.NewFileSet()
	var violations []string

	for _, root := range roots {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, parseErr := parser.ParseFile(fset, path, nil, 0)
			if parseErr != nil {
				return parseErr
			}

			httpAliases := map[string]bool{}
			netAliases := map[string]bool{}
			httpDot := false
			netDot := false

			for _, imp := range file.Imports {
				pkgPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					continue
				}
				var alias string
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				switch pkgPath {
				case "net/http":
					if alias == "." {
						httpDot = true
					} else if alias == "" {
						httpAliases["http"] = true
					} else if alias != "_" {
						httpAliases[alias] = true
					}
				case "net":
					if alias == "." {
						netDot = true
					} else if alias == "" {
						netAliases["net"] = true
					} else if alias != "_" {
						netAliases[alias] = true
					}
				}
			}

			ast.Inspect(file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.SelectorExpr:
					ident, ok := node.X.(*ast.Ident)
					if !ok {
						return true
					}
					if httpAliases[ident.Name] {
						if reason, bad := forbiddenHTTP[node.Sel.Name]; bad {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line, reason))
						}
					}
					if netAliases[ident.Name] {
						if reason, bad := forbiddenNet[node.Sel.Name]; bad {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line, reason))
						}
					}
				case *ast.Ident:
					if httpDot {
						if reason, bad := forbiddenHTTP[node.Name]; bad {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line, reason))
						}
					}
					if netDot {
						if reason, bad := forbiddenNet[node.Name]; bad {
							pos := fset.Position(node.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line, reason))
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "lint_go_gateways error: %v\n", err)
			os.Exit(1)
		}
	}

	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintf(os.Stderr, "go-gateway-lint error: %s\n", v)
		}
		os.Exit(1)
	}
}
