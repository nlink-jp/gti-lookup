package mcp

import (
	"io"
	"log/slog"
	"os"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/gti-lookup/internal/cache"
	"github.com/nlink-jp/gti-lookup/internal/config"
)

// serverName is the name the server reports when a client opens it, and what
// a client lists the server as.
const serverName = "gti-lookup"

// Server holds the tools' dependencies. Build makes the MCP server over it.
// The protocol — both eras, framing, versions, cancellation — is
// nlink-jp/mcp's (organization ADR-030, ADR-0001); the tool conventions —
// argument decoding, structured errors, results, serving — are
// nlink-jp/mcptool's (organization ADR-031, ADR-0002).
type Server struct {
	Cfg     *config.Config
	Cache   *cache.Store
	Version string
	Eng     Engine
	// Log receives the protocol layer's diagnostics (Warn and above); nil
	// means os.Stderr. stdout belongs to the JSON-RPC stream.
	Log io.Writer
}

// Build returns the MCP server, its tools registered in toolDefinitions'
// order. Serve it with mcptool/serve's Run. Diagnostics (Warn and above) go
// to s.Log, or to os.Stderr: stdout belongs to the JSON-RPC stream.
func (s *Server) Build() (*mcptool.Server, error) {
	ms, err := mcptool.New(mcptool.Info{Name: serverName, Version: s.Version, Instructions: instructions}, mcptool.Options{
		Logger: slog.New(slog.NewTextHandler(s.logTo(), &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}

// logTo is where the protocol layer's diagnostics go.
func (s *Server) logTo() io.Writer {
	if s.Log != nil {
		return s.Log
	}
	return os.Stderr
}
