# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-31

### Fixed

- Release archives no longer contain the absolute paths of the machine that built
  them (`go build -trimpath`), and `make verify-release` refuses an
  archive that does.
- Linux archives record `root:root` as the owner of every file. They named the
  account that built them.
- Built with Go 1.27.5, which `go.mod` now requires (it was 1.27.4). The
  published binaries were built with Go 1.27.4, whose standard library has
  GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052.

## [0.3.0] - 2026-11-29

### Changed

- **The MCP tools run on the organization's tool-conventions module,
  nlink-jp/mcptool** (ADR-0002, organization ADR-031): arguments are decoded
  before a tool runs and the server is run by mcptool's `serve.Run`. What a
  client sees:
  - **Argument errors have mcptool's two codes**: a required `id`, `value`
    or `query` left out (or `null`) is `missing_argument`; an argument the
    engine refuses (a path-shaped `id`, an unparseable `value`, a `limit` out
    of range, an unknown `collection_type`, `order_by`, `relationship` or
    behaviour `section`, a negative `offset`), an unknown argument or a wrong
    type is `invalid_arguments` — in place of `invalid_argument`.
    `details.argument` names the argument; the messages are today's, except
    that a missing one is worded `missing required argument "…"` and an
    unknown or wrong-typed one `unknown argument "…"` / `argument "…" must
    be …`; an encode failure is worded mcptool's `the result could not be
    encoded`. `missing_api_key` and GTI's own codes stay. The CLI's codes and
    exit codes are unchanged, apart from the decode fix below.
  - Results are JSON on one line (no indentation), and `<`, `>` and `&` arrive
    unescaped: in result values (the reports, IOC attributes, rule texts,
    behaviour sections and other text GTI returns) and in error messages
    (GTI's error text, the decoder's complaint about an HTML body, a request
    URL, and those that quote the caller's value, id, collection type, order,
    relationship, section or argument name). The
    values are the same.
  - With several problems in one call, the first one reported may change
    (unknown → missing → type).

### Security

- **A redirect to another host no longer carries the API key.** net/http
  forwards a custom header such as `x-apikey` to whatever host a redirect
  names (it strips only `Authorization` and `Cookie`), so an answer
  redirecting elsewhere would have sent the licence key there. A redirect to
  another host now drops the key, and one from https to http is refused; a
  redirect within the API's own host works as before. This covers the CLI and
  the MCP server alike.

### Fixed

- The MCP server's diagnostics (a stdin that cannot be read, a malformed
  request) went to the process's stderr, not to the stderr the `mcp`
  subcommand was given. They go to the subcommand's stderr.
- A failure that was neither the caller's nor GTI's (a result that could not
  be encoded, an internal error) came back as `invalid_argument`, telling the
  caller to fix arguments that were fine. It is `internal_error`.
- **A behaviour summary or a MITRE tree that is not a JSON document is
  `decode_error`**, upstream's failure. It was `invalid_argument`, so the MCP
  tools told the caller to fix arguments that were fine, and the CLI exited
  with the usage-error code (2) instead of the upstream-failure one (1).

## [0.2.0] - 2026-11-28

### Added

- **The MCP server speaks both eras of the protocol** (ADR-0001): the
  2026-07-28 revision, whose clients probe with `server/discover`, as well as
  the earlier `initialize` handshake (2025-11-25, 2025-06-18, 2024-11-05). The
  protocol layer is now the organization's shared module nlink-jp/mcp
  (organization ADR-030); the tools, their arguments and their results are
  unchanged.

### Changed

- An unknown tool is now refused by the protocol (-32602) rather than returned
  as an `unknown_tool` tool result (with its hint to call `get_usage`); the code
    leaves the error vocabulary and usage.md.
- Protocol details now follow the module:
  - `tools/list`, `tools/call` and unknown methods before `initialize` are
    refused with -32602 (an unknown method was -32601);
  - `arguments` that is not an object is refused with -32602;
  - a request with `"id":null` gets -32600 (a `tools/call` with a null id was
    taken for a notification and not answered, and `initialize`, `ping` and
    `tools/list` were answered with a null id), and so does one without
    `"jsonrpc":"2.0"`;
  - a batch gets -32600 (it was a parse error); a parse error is answered
    "parse error" without the decoder's detail;
  - a line over 16 MiB gets -32600 and reading goes on (it ended the server
    with an error);
  - a panic in a tool is answered -32603 and the server goes on (it crashed);
  - up to 256 calls wait behind a running one; more are refused with -32603
    "server busy";
  - `notifications/cancelled` now cancels the call.
    A cancelled call stops its Google Threat Intelligence request (a test pins
    that the engine's ctx ends), and a cancellation at a later stage stops the
    call rather than building an incomplete answer. A degraded result is never
    cached, and the cache is written whole to a temporary file and renamed, so
    no entry is ever partial.

  Requests piped in are still all answered before the server exits at end of
  input.
- `make vuln` — and so `make package` — scans every platform in `PLATFORMS`,
  with the environment `build-all` builds each with. It scanned the host's
  build alone, so an advisory in a Linux- or Windows-only package could not
  stop a release.

### Fixed

- An argument spelt in another case (`{"Value": ...}`) was accepted as the declared one; it is now refused by name, for every tool.
- SIGINT or SIGTERM ended the MCP server by killing the process; a signal now ends it through its context, so its cleanup runs.
- `get_usage` and `cache_status` accepted any argument: get_usage was answered before the argument check and cache_status read none. Both now refuse an undeclared argument by name, as every other tool does (organization ADR-021 §4).
- `cache clear` left behind the temp file a write leaves when the process ends part-way (a SIGTERM past the shutdown grace, a crash); it now removes it too, and counts entries only.

## [0.1.3] - 2026-11-14

### Security

- **Rebuilt with Go 1.27.4, which `go.mod` now requires** (it was `go 1.25.0`).
  No code of the tool changed. v0.1.2 was built with Go 1.27.1; `govulncheck
  -mode binary` finds 10 standard-library advisories in its darwin-arm64
  binary, in `crypto/tls`, `crypto/x509`, `net/http` and `net/textproto`:
  GO-2026-6603, GO-2026-6605, GO-2026-6607, GO-2026-6608, GO-2026-6610,
  GO-2026-6611, GO-2026-6613, GO-2026-6617, GO-2026-6809, GO-2026-6859. All are
  fixed by Go 1.27.4. Binary mode shows that an affected function is linked
  into the binary, not that the tool calls it; each advisory is described at
  `https://pkg.go.dev/vuln/<ID>`.

### Changed

- `make package` runs `govulncheck ./...` first (`make vuln`) and stops on a
  finding, so a release cannot be built past one.

### Fixed

- **`make verify-release` now fails closed.** Its last block chained unzip, the
  packaged binary's `--version` and `spctl` with `&&` and ended the whole chain
  in `|| true`, so a zip that did not unpack or a binary that did not run exited
  0 and the upload proceeded. Each step is now judged on its own, the packaged
  binary's `--version` must contain the tag being released, and only the
  informational `spctl` line may be ignored. Matches the org template
  (CONVENTIONS.md §Code Signing → Verifying a release).
- **The Linux archives no longer carry macOS file metadata.** macOS `tar` wrote
  each bundled file's extended attributes (`com.apple.provenance`, and a Dropbox
  attribute where the tree is synced) into the `.tar.gz` twice: as AppleDouble
  `._` members, which GNU tar extracts as stray `._<name>` files beside the real
  ones, and as `LIBARCHIVE.xattr.*` / `SCHILY.xattr.*` pax headers, which it
  reports as unknown keywords. `make package` now archives with
  `COPYFILE_DISABLE=1 tar --no-xattrs`; each setting stops one of the two.
  Archives already published still carry them; the files themselves are
  unaffected.

### Internal

- `make verify-release` also judges each Linux archive: no AppleDouble or other
  macOS metadata members — listed with `--options 'tar:!mac-ext'`, because a
  plain macOS listing folds `._` members away — no extended attributes as pax
  headers, and exactly the canonical binary, `README.md` and `LICENSE`, compared
  in the C locale.
- The Linux-archive check in `make verify-release` reads each archive's pax
  headers with Python's `tarfile` instead of grepping the decompressed stream,
  which also matched file text that names the keywords (a bundled CHANGELOG,
  for one).

## [0.1.2] - 2026-09-21

### Fixed

- Every MCP tool schema now sets `additionalProperties: false`, as
  organization ADR-021 §10 requires. A validating client refuses a mistyped
  argument instead of forwarding it; the server already decoded strictly, so
  the two halves of the contract now agree. Applied as one pass over the tool
  list (`closeSchemas`) rather than per literal, so a tool added later cannot
  omit it, and pinned by `TestEveryToolSchemaIsClosed` reading the schemas
  back off `tools/list`.

## [0.1.1] - 2026-09-21

### Fixed

- A number in the config file was accepted when it was not one. `NaN` passed the
  range check — it fails every comparison, so "reject what is below the floor"
  lets it through — and `Inf` or `1e300` overflowed the duration it became.
  Ranges are now stated from the inside, with a ceiling.
- `make check` is green again: `make lint` failed on errcheck findings for
  every `fmt.Fprint*` write to the CLI's own stdout/stderr, plus one
  staticcheck suggestion. No behaviour change.
  - `.golangci.yml` excludes only `fmt.Fprint*` from errcheck, so errcheck
    stays meaningful everywhere else (the cache writes files).
  - The upstream status-to-code mapping is a tagged switch (staticcheck
    QF1002).

### Documentation

- The README says how to install the released tool (Homebrew tap, release
  archives); it had described only building from source.

## [0.1.0] - 2026-09-01

First release: threat context from Google Threat Intelligence as a CLI and a
local MCP server, live-verified against the real API.

**Scope is pinned to the GTI Standard feature set**: a feature that cannot
be exercised on a Standard licence cannot be tested, and an untestable
feature does not ship. Enterprise-gated content (curated threat actors,
campaigns, reports, threat profiles, timeline, DTM, collection-linked
rulesets) is out of scope; `search --type` offers `vulnerability`, the one
catalogue type Standard can search.

### Added

- `search-iocs` command / `search_iocs` tool: IOC corpus search in GTI
  intelligence query syntax, rows narrowed to identity, corpus-wide hit
  accounting.
- `behaviour` command / `get_file_behaviour` tool: sandbox behaviour
  summary served as a section index (a live summary measured 2.2 MB) with
  per-section offset/limit paging; keyed sections page in key order.
- `threat --mitre` / `get_threat_mitre_tree`: the collection's ATT&CK tree —
  compact identity view by default (the raw tree measured 258 KB),
  `full: true` / `--json` for everything.
- `hunting` command / `list_hunting_rulesets` + `get_hunting_ruleset`
  tools: the account's own LiveHunt rulesets with YARA text, never cached
  and flagging disabled rulesets ("will not fire").

- Core lookup functionality (read-only, licensed GTI API): `search` /
  `threat` / `ioc` CLI commands and the `search_threats`, `get_threat`,
  `get_threat_related`, `lookup_ioc`, `get_ioc_related` MCP tools, all over
  one shared engine.
  - Indicator type detected from shape (MD5/SHA1/SHA256, IP, domain, URL).
  - The default `ioc` answer is trimmed to `gti_assessment` + associations;
    `--full` / `full: true` opts into the whole report (minus the per-engine
    scan matrix).
  - Relationship pivots take a curated enum plus a free-form
    `relationship_other` passthrough.
  - Page accounting on every list (`retrieved` / `more` / `total_upstream`);
    a failed association expansion is reported as `incomplete` /
    `INCONCLUSIVE` (exit 1) and never cached.
  - MCP tool responses budget the `description` field (capped with
    accounting, escapable via `description_max`).
- Live verification against the real GTI API (2026-09-01, gti-standard
  key): search, reports, both pivot shapes, hash/URL lookups, caching and
  the MCP face all confirmed. The `collection_type` filter is sent in the
  underscore vocabulary the live parser accepts (the documented hyphenated
  values are rejected upstream); text output renders `*_date` attributes as
  dates instead of scientific notation.
- Project scaffold: CLI dispatch with the byte-identical `version` /
  `--version` contract, sectioned-TOML configuration with `GTI_LOOKUP_*` /
  `VT_APIKEY` resolution and two cache TTLs (threat 24 h / IOC 1 h),
  fixed-TTL JSON-file result cache, stdio JSON-RPC 2.0 MCP server with an
  embedded `get_usage` manual and structured `{code, message}` tool errors.
