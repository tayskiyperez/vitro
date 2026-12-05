# AGENTS.md — Contributor & AI Agent Guide for Vitro

Vitro is a single-binary, pure-Rust HTTP/1.1, HTTP/2, HTTPS MITM, WebSocket, gRPC, LLM, and MCP debugging proxy with an embedded Web Workbench UI, terminal TUI, YAML rules engine, and MCP server.

## Architecture Map

| File | Responsibility |
| --- | --- |
| `src/main.rs` | CLI (`clap`) subcommands: default daemon (`--tui`/`--jsonl`/`--no-ui`), `run`, `browser`, `mcp`, `mcp-wrap`, `ca`, `rules`. |
| `src/lib.rs` | `VitroConfig`, `start_vitro()`, session token generation/persistence (`<ca_dir>/session.token`, `0600`), wiring `ProxyContext`. |
| `src/proxy.rs` | Core MITM proxy engine: pooled HTTP/1.1 + HTTP/2 (`hyper-util` + `hyper-rustls`) + `h2c` clients, ALPN `["h2", "http/1.1"]`, `--upstream-proxy` chaining, zero-lag streaming for SSE/NDJSON/gRPC (preserving HTTP/2 trailers) and bodies >4 MB, decompress-before-replace rules, WebSocket MITM, `http://vitro.local` CA onboarding portal. |
| `src/ca.rs` | Local Root CA (`rcgen` + `rustls`), SPKI pin calculation for Chromium zero-trust launches, and bounded LRU cache (512 entries) of leaf TLS server configs. |
| `src/store.rs` | Memory-bounded ring-buffer `FlowStore` (default 50k flows, 32 MB body budget), O(1) incremental `StoreCounters`, zero-clone `llm_summary()`, structured query filter, `diff_flows()` LCS diff, interactive breakpoint `oneshot` synchronization. |
| `src/rules.rs` | Declarative YAML (`yaml_serde`) rules engine with file hot-reload (`notify` fallback polling): `mock`, `map_local`, `map_remote`, `modify`, `block`, `chaos`, `breakpoint`, `passthrough`. Enforces `allow_api_map_local` boundary. |
| `src/llm.rs` | Protocol-aware parser for OpenAI (Chat + Responses API), Anthropic (including `thinking` + cache tokens), Gemini, Ollama, OpenRouter/DeepSeek/Groq/xAI SSE/NDJSON reassembly, tool calls, token cost estimation, and HTTP/SSE MCP detection. |
| `src/decoders.rs` | Gzip/Deflate/Brotli decompression (capped at 8 MB), JWT extraction, GraphQL parsing, schema-less gRPC/Protobuf wire decoding, HAR 1.2 export/import, and cURL/fetch/Python code generators. |
| `src/api.rs` | Authenticated local Control API & WebSocket feed (`/` pre-compressed gzip UI with injected session token, `/healthz`, `/ws`, `/api/*`). |
| `src/ui/index.html` | Single-file embedded Web Workbench UI (zero external runtime deps, virtualized 50k flow list, WebSocket-pushed stats, Flow Diff modal, Composer, Rules YAML editor, Breakpoints, LLM view). |
| `src/launcher.rs` | Zero-pollution runners: `vitro run -- <cmd>` (injects proxy + CA trust env vars for Node/Python/Go/Rust/curl/OpenSSL), `vitro browser` (ephemeral Chromium profile + SPKI pin), `vitro mcp-wrap` (stdio JSON-RPC tee). |
| `src/mcp.rs` | Built-in stdio MCP server (`vitro mcp`) exposing 8 debugging tools to AI coding agents. |
| `src/tui.rs` | Optional `ratatui` terminal UI (`--features tui`, enabled by default). |

## Non-Negotiable Security & Reliability Invariants

1. **Loopback Control API defense-in-depth (`src/api.rs`)**:
   - Never add `Access-Control-Allow-Origin: *`.
   - Always validate `Host` against loopback (`127.0.0.1`, `localhost`, `::1`, or configured `ui_addr`) to defeat DNS rebinding.
   - Always reject cross-origin `Origin` headers.
   - Every `/api/*` and `/ws` endpoint must verify the 256-bit `X-Vitro-Token` (or `?token=`) using constant-time comparison. Only `/` (same-origin HTML shell) and `/healthz` are unauthenticated.
2. **No arbitrary local file read over HTTP API (`src/rules.rs`)**:
   - `RuleAction::MapLocal` is permitted from trusted local YAML files (`--rules vitro.yaml`), never over `POST /api/rules` or `PUT /api/rules/yaml` unless `--allow-api-map-local` is explicitly passed.
3. **Bounded memory under hostile or large traffic (`src/store.rs`, `src/proxy.rs`, `src/decoders.rs`)**:
   - Never buffer unbounded request/response streams in memory: requests/responses >4 MB or unknown-length chunked streams flow through bounded `mpsc` channels while capturing only a bounded preview.
   - Decompression is capped at `MAX_DECOMPRESSED_BYTES` (8 MB) to resist zip bombs.
   - Keep `FlowStore::stats()` strictly O(1) via incremental `StoreCounters`.
4. **Pure Rust, zero system C/OpenSSL runtime dependencies**:
   - Use `rustls` + `ring` + `webpki-roots`. Do not introduce `openssl-sys` or deprecated `serde_yaml`/`serde_yml`.

## Build, Lint & Test Commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
cargo run --release --example bench
```

## Using Vitro from an AI Coding Agent (MCP)

Configure `vitro mcp` as a stdio MCP server in Claude Code, Cursor, Codex, or Antigravity:

```json
{
  "mcpServers": {
    "vitro": {
      "command": "vitro",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `vitro mcp`:
`list_flows`, `get_flow`, `diff_flows`, `get_llm_summary`, `replay_request`, `list_rules`, `add_rule`, `clear_flows`.
