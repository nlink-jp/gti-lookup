// Package mcp is gti-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp's server.ToolServer (ADR-0001), exposing
// search_threats, get_threat, get_threat_related, lookup_ioc,
// get_ioc_related, cache_status and get_usage over the shared engine.
//
// get_usage is canonical: the mcp-tactics skill deliberately documents no
// parameters, so the embedded manual is what an agent reads before its first
// call. Tool errors are structured JSON ({code, message}); tool arguments are
// decoded strictly so a mistyped parameter is surfaced, not swallowed.
//
// The response budget lives at this boundary: get_threat caps the description
// field (accounted, escapable via description_max) because this is where a
// result enters a model's context — the engine and the CLI stay complete.
//
// The server ends at end of input, answering every request that arrived, or
// on SIGINT or SIGTERM; notifications/cancelled cancels the one call it names.
package mcp
