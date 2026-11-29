package app

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/nlink-jp/mcptool/serve"

	"github.com/nlink-jp/gti-lookup/internal/cache"
	"github.com/nlink-jp/gti-lookup/internal/config"
	"github.com/nlink-jp/gti-lookup/internal/engine"
	"github.com/nlink-jp/gti-lookup/internal/gti"
	"github.com/nlink-jp/gti-lookup/internal/mcp"
)

// runMCP serves the stdio MCP server until stdin closes, answering every
// request that arrived, or until SIGINT or SIGTERM.
func runMCP(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	var configPath string
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { usage(stderr) }
	fs.StringVar(&configPath, "config", "", "config file path")
	fs.StringVar(&configPath, "c", "", "config file path (shorthand)")
	if _, err := parseInterleaved(fs, args); err != nil {
		return exitError
	}

	cfg, err := config.Load(configPath, 0)
	if err != nil {
		fmt.Fprintf(stderr, "gti-lookup: %v\n", err)
		return exitError
	}
	store := &cache.Store{Dir: cfg.CacheDir}
	client := gti.New(cfg.BaseURL, cfg.APIKey, cfg.Timeout, "gti-lookup/"+version)

	srv := &mcp.Server{
		Log:     stderr,
		Cfg:     cfg,
		Cache:   store,
		Version: version,
		Eng:     engine.New(cfg, store, client),
	}

	ms, err := srv.Build()
	if err != nil {
		fmt.Fprintf(stderr, "gti-lookup: mcp: %v\n", err)
		return exitError
	}
	// serve.Run cancels the server's ctx on SIGINT and SIGTERM (a test stands
	// in for the signal through serve.NotifyContext): it returns at once.
	if err := serve.Run(context.Background(), ms, serve.Options{Stdin: stdin, Stdout: stdout}); err != nil {
		fmt.Fprintf(stderr, "gti-lookup: mcp: %v\n", err)
		return exitError
	}
	return exitOK
}
