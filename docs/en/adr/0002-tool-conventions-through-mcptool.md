# ADR-0002: Take the tool conventions from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | gti-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/gti-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still copied into this repository:
- the shell in `internal/mcp/server.go` (`handle`, `callTool`, `toolText`, `toolRawText`, `toolError`) and `structuredError`
- `decodeArgs`, `argNames`, `argError`
- the serving hook (`notifyContext`) and `(*Server).Serve`
- the three probes and the client-over-pipe tests

gti-lookup is a lookup with structured errors (`{code, message}`): family B of mcptool's migration policy, whose reference implementation is shodan-lookup (its ADR-0002). It follows otx-lookup's ADR-0002, which has the same shape.

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.5). The items that apply here:

1. **Registering the tools (policy §2.1)**:
   - The ten tools that take arguments are registered with `mcptool.Add`, each with its own argument struct (the anonymous structs of before, named).
   - `cache_status` and `get_usage` are registered with `AddNoArgs`. Their schemas have an empty `properties: {}`, closed by `closeSchemas`, which stays.
   - The schemas and the structs had the same set of names (registration checks it).
   - `(*Server).Serve` becomes `(*Server).Build`, which returns a `*mcptool.Server` (as in otx-lookup).
2. **Handlers and errors (policy §2.2)**: argument errors move from today's `invalid_argument` to mcptool's two codes (the user's decision, 2026-11-28).

| Failure | Code today | Code from now | details |
|---|---|---|---|
| A required `id`, `value` or `query` left out, or `null` | `invalid_argument` | `missing_argument` (mcptool) | `argument: <name>` |
| An argument the engine refuses (a path-shaped `id`, an unparseable `value`, a `limit` out of range, an unknown `collection_type`, `order_by`, `relationship` or behaviour `section`, a negative `offset`, ...) | `invalid_argument` | `invalid_arguments` | `argument: <name>` |
| An unknown name, a wrong type | `invalid_argument` | `invalid_arguments` (mcptool) | `argument: <name>` |
| No key | `missing_api_key` | unchanged | — |
| GTI's failures | `auth_error`, `forbidden`, `not_found`, `bad_request`, `quota_exceeded`, `upstream_error`, `network_error`, `decode_error` | unchanged | — |
| The result cannot be encoded, an internal error | `invalid_argument` | `internal_error` (mcptool) | — |

   - Messages stay as they are, the engine's checks' included. A call without a required argument is refused by mcptool, so its message is mcptool's `missing required argument "…"`. A result that cannot be encoded is worded mcptool's `the result could not be encoded` instead of `encode result: …`.
   - The engine's `invalid_argument` errors (`engine.Error`) carry the name of the argument refused (`Arg`). The handler only turns that into `invalid_arguments` and `details.argument`, and copies no check. The engine's codes stay, so the CLI's codes and exit codes do not change (apart from the `fix(engine)` that makes an undecodable document `decode_error`).
   - The engine's and GTI's other codes are returned as they are. Anything else is mcptool's `internal_error`.
   - `get_usage` still returns the manual as plain text (`mcptool.Text`).
3. **Serving (policy §2.3)**: `runMCP` builds the server with `(*Server).Build` and runs it with `serve.Run`. `notifyContext` goes. The signal test uses the `serve.NotifyContext` hook, and the streams are passed in `serve.Options`. mcptool's default options (`Workers` 1, `QueueDepth` 256, a log of Warn and above to stderr) are the values used until now (ADR-0001 decision 2). A cancellation stops the engine through the call's ctx, as before (ADR-0001 decision 5). `Serve`'s refusal of a nil input goes: `serve.Run` takes nil to mean stdin, and `runMCP` always passes an input.
4. **Tests (policy §5)**:
   - The tool tests sit on `tooltest`. The tests written as request lines stay, on a shim (`serveOverClient`) that turns each line into a call on a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - Every failure code has a test at the MCP level on every tool that takes arguments. Messages are compared whole.
   - A manual test (`usage_test.go`) is added. There was none, and nothing held the manual to the tools, arguments and codes.
   - Before and after are compared with `mcpsnap` (before: v0.2.0, with the key unset; every call it sends is refused while the arguments are read, so nothing reaches GTI).
5. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (floor v0.1.1; ADR-031 §3). `github.com/nlink-jp/mcp` becomes v0.4.0 (mcptool requires it).
6. **Version**: a minor bump (v0.3.0).

## What changes outside (from mcptool's detailed design §5.1)

- A value's JSON is one line (no more indentation). The values are the same.
- `<`, `>` and `&` arrive as they are, not as `\u003c`, `\u003e`, `\u0026`. The values are the same. Concretely:
  - result values: the reports, IOC attributes, rule texts, behaviour sections and other text GTI returns.
  - error texts: GTI's error bodies; the decoder's message when a 200 carries a body that is not JSON (`invalid character '<' …` for an HTML page); the request URL in a `network_error` message (a query holds `&`); the checks' messages that quote the caller's `value`, `id`, `collection_type`, `order_by`, `relationship`, `relationship_other` or `section`; mcptool's `unknown argument "…"`, which quotes the caller's name.
- Argument errors take the codes in the table above, with the name in `details.argument`. An unknown name or a wrong type reads `unknown argument "…"` or `argument "…" must be …`.
- In a call with several errors, the one reported first may change (unknown, then required, then type).
- The recovery table in the manual (`usage.md`) is rewritten with the codes above.

These changes go in one commit. Each comes from replacing the shell with mcptool, and none can be had apart from the others.

## Defects found (closed by the migration; those fixed in a commit of their own say so)

- A failure that was neither the caller's nor GTI's (a result that could not be encoded, an internal error) came back as `invalid_argument`, telling the caller to fix arguments that were fine. It is `internal_error` (item 2 above).
- A behaviour summary or a MITRE tree that does not decode as a JSON document — GTI's failure — came back as `invalid_argument`: the MCP tools told the caller to fix arguments that were fine, and the CLI exited with the usage-error code (2). It is `decode_error` (the `fix(engine)` commit).
- A redirect to another host carried the `x-apikey` header (net/http forwards custom headers other than `Authorization` and `Cookie` to the redirect's host; measured in a test). A redirect to another host now drops the key, and one from https to http is refused (the `security(gti)` commit).
- The MCP server's diagnostics (a stdin that cannot be read, a malformed request) went to the process's stderr, not to the one the `mcp` subcommand was given (the defect vpn-lookup fixed in v0.2.0). They come in through `Server.Log` and go to the subcommand's stderr (the `fix(mcp)` commit; found by the independent pass).

## Consequences

- `internal/mcp` keeps only the tools, the schemas and the response budget (the description cap, the compact MITRE tree).
- A defect in the conventions is fixed once in mcptool and arrives here when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Let the handler run the engine's checks before the engine | Two copies of one check; fixing one leaves the CLI and MCP apart. An engine error that carries the argument's name is enough |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0001, shodan-lookup's and otx-lookup's ADR-0002
- Issue nlink-jp/gti-lookup#2
