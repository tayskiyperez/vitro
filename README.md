# Vitro

[![CI](https://github.com/tayskiyperez/vitro/actions/workflows/ci.yml/badge.svg)](https://github.com/tayskiyperez/vitro/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tayskiyperez/vitro)](https://github.com/tayskiyperez/vitro/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Single-binary (4.8 MB), pure-Rust HTTP/1.1, HTTP/2, HTTPS MITM, WebSocket, gRPC, LLM & MCP debugging proxy for Windows, macOS, and Linux.**

No Electron. No JVM. No Python runtime. No OpenSSL dependency. No accounts or paywalls.

Vitro combines the everyday HTTP/HTTPS debugging workflow of Charles Proxy, Proxyman, and Fiddler, the one-command zero-pollution interception of HTTP Toolkit, and native AI/LLM stream & Model Context Protocol (MCP) inspection — inside one static binary that idles at **8.7 MB RSS** and sustains **23,700+ req/s**.

![Vitro live demo: Anthropic thinking/SSE, OpenAI tool calls, MCP inspection, Flow Diff, and Light Mode](docs/demo.gif)

<details>
<summary>High-resolution screenshots (Dark AI/LLM, Flow Diff, Light GraphQL/JWT)</summary>

![Dark Mode — Anthropic Claude Sonnet 4 SSE & Thinking Inspector](docs/screenshot-dark-llm.png)
![Flow Diff — Headers & Unified JSON Body Diff](docs/screenshot-diff.png)
![Light Mode — Timing Waterfall, Decoded JWT & GraphQL](docs/screenshot-light.png)

</details>

---

## Benchmarks & Footprint

Measured on Windows x86_64 with `target/release/vitro.exe` (`opt-level = "z"`, LTO, stripped — includes embedded Web UI, Ratatui TUI, local TLS CA, HTTP/2 + h2c pooling, and all protocol decoders):

| Metric | Vitro (`0.1.0`) | Reproduce |
| :--- | :--- | :--- |
| **Binary size** | **4.80 MB** | `cargo build --release` |
| **Idle memory (RSS)** | **8.7 MB** | `python benchmarks/bench.py` |
| **RSS after 1,000 live flows** | **14.8 MB** | `python benchmarks/bench.py` |
| **Native throughput (32 workers, 16k reqs)** | **23,741 req/s** | `cargo run --release --example bench` |
| **Latency overhead (p50 / p95 / p99)** | **1.25 ms / 1.81 ms / 2.60 ms** | `cargo run --release --example bench` |
| **Memory cap** | Hard ring buffer (`--max-flows 50000`, `--max-body-mb 32`) | Streaming >4 MB without OOM |

### How It Compares

| | Vitro | Charles Proxy | Fiddler Everywhere | HTTP Toolkit | mitmproxy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Runtime** | Single Rust binary (4.8 MB) | Java (JVM) | Electron | Electron | Python |
| **Idle RAM** | ~9 MB | ~250–400 MB | ~400–900 MB | ~300–500 MB | ~45–80 MB |
| **Platforms** | Win / macOS / Linux | Win / macOS / Linux | Win / macOS / Linux | Win / macOS / Linux | Win / macOS / Linux |
| **License / Cost** | MIT, free | $50 paid | Subscription + login | AGPL + Pro paywall | MIT |
| **One-command process/browser intercept** | Built-in (`run`, `browser`) | Manual | Partial | Built-in | Manual |
| **Native LLM SSE reassembly & cost** | Built-in (OpenAI, Anthropic, Gemini, Ollama) | No | No | No | Plugin |
| **MCP HTTP + stdio inspector & server** | Built-in (`mcp`, `mcp-wrap`) | No | No | No | No |
| **UI** | Embedded Web UI (virtualized 50k rows) + TUI + JSONL | Desktop GUI | Desktop GUI | Desktop GUI | TUI / Web |

---

## Install

| Platform | Pre-built archive (~2.1–2.5 MB) |
| :--- | :--- |
| **macOS (Apple Silicon)** | [`vitro-v0.1.0-aarch64-apple-darwin.tar.gz`](https://github.com/tayskiyperez/vitro/releases/latest/download/vitro-v0.1.0-aarch64-apple-darwin.tar.gz) |
| **macOS (Intel)** | [`vitro-v0.1.0-x86_64-apple-darwin.tar.gz`](https://github.com/tayskiyperez/vitro/releases/latest/download/vitro-v0.1.0-x86_64-apple-darwin.tar.gz) |
| **Linux (x86_64)** | [`vitro-v0.1.0-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/tayskiyperez/vitro/releases/latest/download/vitro-v0.1.0-x86_64-unknown-linux-gnu.tar.gz) |
| **Windows (x86_64)** | [`vitro-v0.1.0-x86_64-pc-windows-msvc.zip`](https://github.com/tayskiyperez/vitro/releases/latest/download/vitro-v0.1.0-x86_64-pc-windows-msvc.zip) |
| **Checksums** | [`SHA256SUMS.txt`](https://github.com/tayskiyperez/vitro/releases/latest/download/SHA256SUMS.txt) |

Or install directly via Cargo (Rust 1.80+):

```bash
cargo install --git https://github.com/tayskiyperez/vitro
```

---

## Quick Start (10 seconds)

### 1. Start Vitro (Proxy on `:8080`, Web Workbench on `:8081`)

```bash
vitro
```

Open `http://127.0.0.1:8081` in your browser, or run directly inside your terminal with Vim keybindings:

```bash
vitro --tui
```

### 2. Intercept any CLI tool or AI coding agent with zero OS proxy changes

```bash
vitro run -- curl https://httpbin.org/json
vitro run -- python app.py
vitro run -- claude
vitro shell
```

`vitro run` and `vitro shell` inject `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `DENO_CERT`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `NPM_CONFIG_CAFILE`, and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` strictly for that child process.

### 3. Intercept a browser safely using SPKI pinning

```bash
vitro browser https://example.com
```

Launches Chrome, Edge, Brave, or Chromium in an isolated temporary profile (`0700` on Unix) using `--proxy-server` and `--ignore-certificate-errors-spki-list=<Vitro CA SHA-256 SPKI pin>` — zero modifications to your personal browser profile or OS root trust store.

### 4. Inspect stdio MCP servers (`mcp-wrap`)

```bash
vitro mcp-wrap -- npx -y @modelcontextprotocol/server-filesystem .
```

Proxies JSON-RPC 2.0 stdin/stdout untouched while streaming every `tools/call`, `resources/read`, request/response payload, error, and latency directly into Vitro.

### 5. Give AI coding agents live traffic visibility (`vitro mcp`)

Configure Vitro as an MCP server in Claude Code, Cursor, Codex, or Antigravity:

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

Exposed MCP tools: `list_flows`, `get_flow`, `diff_flows`, `get_llm_summary`, `replay_request`, `list_rules`, `add_rule`, `clear_flows`.

---

## Core Capabilities

- **Pooled HTTP/1.1, HTTP/2 & HTTPS MITM**: Pure-Rust `hyper 1` + `rustls` + `hyper-rustls` connection pooling (`["h2", "http/1.1"]` ALPN + cleartext `h2c` for local gRPC), LRU-cached ECDSA P-256 leaf certs, TLS pass-through allowlist (`--passthrough "*.apple.com"`), corporate `--upstream-proxy http://user:pass@corp:8080` chaining, and `http://vitro.local` + terminal QR code (`vitro ca`) for iOS/Android onboarding.
- **Zero-Lag Streaming & Bounded Memory**: SSE (`text/event-stream`), NDJSON, gRPC (preserving HTTP/2 `grpc-status` / `grpc-message` trailers), unknown-length chunked streams, and uploads/downloads >4 MB stream through bounded channels without buffering full payloads into RAM.
- **AI / LLM Traffic Inspector**: Recognizes OpenAI (Chat Completions + Responses API), Anthropic (including `thinking` blocks and cache read/write token accounting), Google Gemini, Ollama, OpenRouter, DeepSeek, Groq, and xAI. Reassembles streaming tokens, tool calls, TTFT, tokens/sec, and estimated USD spend.
- **MCP Inspector**: Captures both HTTP/SSE and stdio (`vitro mcp-wrap`) Model Context Protocol calls.
- **WebSocket MITM**: Captures bidirectional `ws://` and `wss://` frames in real time (payload previews capped to protect memory while forwarding original frames untouched).
- **Protocol Decoders**: Transparent `gzip` / `deflate` (RFC 1950 zlib + raw fallback) / `brotli` decompression (capped at 8 MB against zip bombs), GraphQL operation & variable parsing, inline JWT decoding with expiry status, and schema-less gRPC (5-byte framed) & raw Protobuf binary wire decoding.
- **Hot-Reloading YAML Rules (`vitro.yaml`)**: `mock`, `map_local`, `map_remote`, `modify` (headers, CORS, decompress-before-replace body rewriting), `chaos` (latency, jitter, probabilistic failure), `block`, `breakpoint`, and `passthrough`. See [`vitro.example.yaml`](vitro.example.yaml).
- **Flow Diff, Interactive Breakpoints, Replay & Exports**: Compare any two flows (timing/size delta, multi-value header diff, LCS line diff in UI, API `/api/diff`, and MCP `diff_flows`), pause & edit live requests/responses, export/import HAR 1.2, and copy as shell-safe `curl`, JS `fetch`, or Python `requests`.
- **Structured Filter Language**: `is:llm`, `is:mcp`, `is:ws`, `is:grpc`, `is:graphql`, `is:err`, `is:mock`, `status:5xx`, `method:POST`, `host:api`, `>300ms`, plus free-text search across a 60fps virtualized 50k-row Web UI.

---

## Security Model

Local debugging proxies expose sensitive headers and cookies if their control plane is left open. Vitro hardens its local Control API by default:

- **Loopback-only binding**: Binds strictly to `127.0.0.1` unless explicitly configured otherwise.
- **Per-session 256-bit authentication**: Generates a 256-bit OS CSPRNG token (`X-Vitro-Token`), verified in constant time (`subtle::ConstantTimeEq`), persisted atomically with `0600` permissions on Unix (`<ca_dir>/session.token`) and injected only into the same-origin HTML shell. Query `?token=` is accepted strictly for WebSocket upgrades and CA cert downloads — never for mutating API routes.
- **DNS rebinding & cross-origin protection**: Rejects non-loopback `Host` headers and cross-origin `Origin` headers; never emits `Access-Control-Allow-Origin: *`; sets `X-Frame-Options: DENY` and a strict `Content-Security-Policy`.
- **`map_local` isolation**: Local file mapping is permitted only from trusted `vitro.yaml` files on disk, never created or enabled via the HTTP API unless `--allow-api-map-local` is explicitly passed.
- **Self-loop & DoS defenses**: Rejects recursive proxy loops with `508 Loop Detected`, caps Control API request bodies (`413 Payload Too Large`), caps decompression budgets, and enforces timeouts on `CONNECT` and TLS handshakes.
- **Zero `unsafe` code** across the entire `src/` tree.

---

## What Vitro Does NOT Do (Honest Scope)

- **No L3/L4 packet capture** — not a replacement for Wireshark, tcpdump, or Sniffnet.
- **No offensive security scanner or SSL-pinning bypass exploits** — not a replacement for Burp Suite or Caido.
- **No cloud sync, accounts, or telemetry** — all captured flows stay in bounded RAM on your machine.
- **No Electron/CEF GUI** — the Web Workbench is a single embedded HTML file (~28 KB, pre-gzipped once at startup) paired with an optional Ratatui TUI.

---

## Building From Source & Agent Docs

Requires Rust 1.80+:

```bash
git clone https://github.com/tayskiyperez/vitro.git
cd vitro
cargo test --all-targets
cargo build --release
```

Build headless without the TUI (`--no-default-features`):

```bash
cargo build --release --no-default-features
```

For contributors and AI coding agents, see [`AGENTS.md`](AGENTS.md) (module map, security invariants, build commands) and [`llms.txt`](llms.txt).

## License

MIT — see [LICENSE](LICENSE).
