// Package mcp is gti-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp (ADR-0001), on nlink-jp/mcptool's tool
// conventions (ADR-0002), exposing the twelve tools of toolDefinitions —
// threat and IOC search, threats with their relations and ATT&CK tree, IOC
// lookups and relations, file behaviour, the account's hunting rulesets,
// cache_status and get_usage — over the shared engine.
//
// get_usage is canonical: the mcp-tactics skill deliberately documents no
// parameters, so the embedded manual is what an agent reads before its first
// call. Tool errors are structured JSON ({code, message, details}); mcptool
// decodes the arguments strictly, so a mistyped parameter is invalid_arguments
// naming it, not swallowed.
//
// The response budget lives at this boundary: get_threat caps the description
// field (accounted, escapable via description_max) because this is where a
// result enters a model's context — the engine and the CLI stay complete.
//
// The server ends at end of input, answering every request that arrived, or
// on SIGINT or SIGTERM; notifications/cancelled cancels the one call it names.
package mcp
