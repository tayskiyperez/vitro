//! Local Control HTTP + WebSocket API powering the embedded Web Workbench UI,
//! `vitro mcp`, and `vitro mcp-wrap`.
//!
//! Security model:
//! - Strictly rejects non-loopback `Host` headers (DNS rebinding defense).
//! - No wildcard CORS (`Access-Control-Allow-Origin: *` is never emitted).
//! - Rejects cross-origin `Origin` headers on API/WS routes.
//! - Requires a per-session 256-bit `X-Vitro-Token` (or `?token=` for WS/downloads),
//!   injected into the same-origin HTML shell and stored in `<ca_dir>/session.token` (`0600`).

use crate::decoders::{
    build_flow_detail, export_har, import_har, to_curl, to_fetch, to_python_requests,
};
use crate::model::{
    BreakpointDecision, Flow, FlowEvent, FlowKind, FlowState, HeaderEntry, HttpTiming, McpInfo,
};
use crate::proxy::{execute_composed_request, ProxyContext};
use crate::rules::{Rule, RuleApiError};
use anyhow::{Context, Result};
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::{json, Value};
use sha1::{Digest as Sha1Digest, Sha1};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

const EMBEDDED_UI_TEMPLATE: &str = include_str!("ui/index.html");
const MAX_API_JSON_BYTES: usize = 2 * 1024 * 1024; // 2 MB cap for Control API JSON/YAML payloads
const MAX_API_HAR_BYTES: usize = 32 * 1024 * 1024; // 32 MB cap for HAR imports

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct CachedUiAssets {
    raw: Bytes,
    gzipped: Bytes,
}

pub async fn bind_api(addr: &str) -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind Vitro UI/API server on {addr}"))?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

pub async fn run_api_server(listener: TcpListener, ctx: Arc<ProxyContext>) -> Result<()> {
    // Pre-render the HTML shell with this session's token and gzip-compress it ONCE.
    let ui_cache = Arc::new(build_cached_ui(&ctx.api_token));

    // Push O(1) stats over WebSocket every 500ms strictly when subscribers exist.
    let stats_ctx = Arc::clone(&ctx);
    let _stats_guard = AbortOnDrop(tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
        loop {
            tick.tick().await;
            if stats_ctx.store.subscriber_count() == 0 {
                continue;
            }
            let st = stats_ctx.store.stats(
                &stats_ctx.proxy_addr,
                &stats_ctx.ui_addr,
                &stats_ctx.ca.ca_cert_path().to_string_lossy(),
                stats_ctx.ca.spki_pin_base64(),
            );
            stats_ctx.store.broadcast(FlowEvent::Stats(Box::new(st)));
        }
    }));

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let ctx = Arc::clone(&ctx);
        let ui_cache = Arc::clone(&ui_cache);

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let ctx = Arc::clone(&ctx);
                let ui_cache = Arc::clone(&ui_cache);
                async move { Ok::<_, Infallible>(route_api(req, ctx, ui_cache).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await;
        });
    }
}

fn build_cached_ui(token: &str) -> CachedUiAssets {
    let rendered = EMBEDDED_UI_TEMPLATE.replace("__VITRO_SESSION_TOKEN__", token);
    let raw_bytes = rendered.into_bytes();
    let mut enc = GzEncoder::new(
        Vec::with_capacity(raw_bytes.len() / 3),
        Compression::default(),
    );
    let gzipped = if enc.write_all(&raw_bytes).is_ok() {
        enc.finish().unwrap_or_else(|_| raw_bytes.clone())
    } else {
        raw_bytes.clone()
    };
    CachedUiAssets {
        raw: Bytes::from(raw_bytes),
        gzipped: Bytes::from(gzipped),
    }
}

fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if tail.is_empty() {
            return Some((ip.to_string(), None));
        }
        let port = tail.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((ip.to_string(), Some(port)));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        return Some((h.to_string(), Some(port)));
    }
    Some((s.to_string(), None))
}

fn is_valid_local_host(headers: &HeaderMap, ui_addr: &str) -> bool {
    let Some(host_val) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((host_only, _port)) = parse_host_header(host_val) else {
        return false;
    };
    let ui_sock = ui_addr.parse::<SocketAddr>().ok();
    let ui_ip = ui_sock.map(|sa| sa.ip().to_string());

    host_only.eq_ignore_ascii_case("127.0.0.1")
        || host_only.eq_ignore_ascii_case("localhost")
        || host_only == "::1"
        || ui_ip
            .as_deref()
            .is_some_and(|ip| host_only.eq_ignore_ascii_case(ip))
}

fn is_valid_origin(headers: &HeaderMap, ui_addr: &str) -> bool {
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return true; // Non-browser clients (curl, vitro mcp, reqwest) omit Origin
    };
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return false;
    }
    let Some(h_raw) = parsed.host_str() else {
        return false;
    };
    let h = h_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h_raw);
    let ui_sock = ui_addr.parse::<SocketAddr>().ok();
    let ui_ip = ui_sock.map(|sa| sa.ip().to_string());
    let ui_port = ui_sock.map(|sa| sa.port());

    let host_ok = h == "127.0.0.1"
        || h.eq_ignore_ascii_case("localhost")
        || h == "::1"
        || ui_ip
            .as_deref()
            .is_some_and(|ip| h.eq_ignore_ascii_case(ip));
    let port_ok = parsed.port_or_known_default() == ui_port;
    host_ok && port_ok
}

fn check_auth_token(
    headers: &HeaderMap,
    params: &HashMap<String, String>,
    allow_query_token: bool,
    expected: &str,
) -> bool {
    if let Some(hdr) = headers.get("x-vitro-token").and_then(|v| v.to_str().ok()) {
        return constant_time_eq(hdr.as_bytes(), expected.as_bytes());
    }
    if allow_query_token {
        if let Some(q) = params.get("token") {
            return constant_time_eq(q.as_bytes(), expected.as_bytes());
        }
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

async fn route_api(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    ui_cache: Arc<CachedUiAssets>,
) -> Response<Full<Bytes>> {
    // 1. DNS rebinding protection on every single endpoint
    if !is_valid_local_host(req.headers(), &ctx.ui_addr) {
        return json_err(StatusCode::FORBIDDEN, "invalid Host header (loopback only)");
    }

    // 2. Reject cross-origin browser requests (no wildcard CORS)
    if !is_valid_origin(req.headers(), &ctx.ui_addr) {
        return json_err(StatusCode::FORBIDDEN, "cross-origin access denied");
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let params = parse_query_params(&query);

    // 3. Embedded Web Workbench UI (same-origin document load — never exposed cross-origin)
    if method == Method::GET && (path == "/" || path == "/index.html") {
        let accepts_gzip = req
            .headers()
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.contains("gzip"))
            .unwrap_or(false);
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-frame-options", "DENY")
            .header("x-content-type-options", "nosniff")
            .header("referrer-policy", "no-referrer")
            .header(
                "content-security-policy",
                "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
            );
        if accepts_gzip {
            builder = builder.header("content-encoding", "gzip");
            return builder.body(Full::new(ui_cache.gzipped.clone())).unwrap();
        }
        return builder.body(Full::new(ui_cache.raw.clone())).unwrap();
    }

    // Health check without exposing sensitive data (used by startup probes)
    if method == Method::GET && path == "/healthz" {
        return json_ok(&json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}));
    }

    // 4. All /api/* and /ws routes require the per-session cryptographic token.
    // Query parameter `?token=` is permitted strictly for WebSocket upgrades and GET CA downloads.
    let allow_query_token =
        method == Method::GET && (path == "/ws" || path == "/api/ca.pem" || path == "/api/ca.crt");
    if !check_auth_token(req.headers(), &params, allow_query_token, &ctx.api_token) {
        return json_err(StatusCode::UNAUTHORIZED, "missing or invalid X-Vitro-Token");
    }

    // Live WebSocket event feed
    if method == Method::GET && path == "/ws" {
        return handle_api_ws(req, ctx);
    }

    // CA download
    if method == Method::GET && (path == "/api/ca.pem" || path == "/api/ca.crt") {
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-x509-ca-cert")
            .header(
                "content-disposition",
                "attachment; filename=\"vitro-ca.pem\"",
            )
            .body(Full::new(Bytes::from(
                ctx.ca.ca_cert_pem().as_bytes().to_vec(),
            )))
            .unwrap();
    }

    // O(1) Stats & Zero-Clone LLM Summary
    if method == Method::GET && path == "/api/stats" {
        let stats = ctx.store.stats(
            &ctx.proxy_addr,
            &ctx.ui_addr,
            &ctx.ca.ca_cert_path().to_string_lossy(),
            ctx.ca.spki_pin_base64(),
        );
        return json_ok(&stats);
    }

    if method == Method::GET && path == "/api/llm/summary" {
        return json_ok(&ctx.store.llm_summary());
    }

    // Flow Diff (`GET /api/diff?a=1&b=2`)
    if method == Method::GET && path == "/api/diff" {
        let a = params.get("a").and_then(|s| s.parse::<u64>().ok());
        let b = params.get("b").and_then(|s| s.parse::<u64>().ok());
        return match (a, b) {
            (Some(id_a), Some(id_b)) => match ctx.store.diff_flows(id_a, id_b) {
                Some(diff) => json_ok(&diff),
                None => json_err(StatusCode::NOT_FOUND, "one or both flows not found"),
            },
            _ => json_err(
                StatusCode::BAD_REQUEST,
                "query params `a` and `b` are required",
            ),
        };
    }

    // Flows CRUD
    if method == Method::GET && path == "/api/flows" {
        let filter = params
            .get("filter")
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str());
        let limit = params
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(500)
            .min(50_000);
        let offset = params
            .get("offset")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let list = ctx.store.list_summaries(filter, limit, offset);
        return json_ok(&list);
    }

    if method == Method::DELETE && path == "/api/flows" {
        ctx.store.clear();
        return json_ok(&json!({"ok": true}));
    }

    // Flow sub-routes: /api/flows/:id, /api/flows/:id/replay, /api/flows/:id/export/:fmt
    if let Some(rest) = path.strip_prefix("/api/flows/") {
        let segs: Vec<&str> = rest.split('/').collect();
        if let Ok(id) = segs[0].parse::<u64>() {
            if segs.len() == 1 && method == Method::GET {
                return match ctx.store.get(id) {
                    Some(f) => json_ok(&build_flow_detail(&f)),
                    None => json_err(StatusCode::NOT_FOUND, "flow not found"),
                };
            }
            if segs.len() == 2 && segs[1] == "replay" && method == Method::POST {
                let body = match read_json_body(req, MAX_API_JSON_BYTES).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let Some(orig) = ctx.store.get(id) else {
                    return json_err(StatusCode::NOT_FOUND, "flow not found");
                };
                let m = body
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&orig.method)
                    .to_string();
                let u = body
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&orig.url)
                    .to_string();
                let hdrs: Vec<HeaderEntry> = body
                    .get("headers")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or(orig.request_headers);
                let payload = body
                    .get("body")
                    .and_then(|v| v.as_str())
                    .map(|s| s.as_bytes().to_vec())
                    .unwrap_or(orig.request_body);

                return match execute_composed_request(&ctx, &m, &u, hdrs, payload, "replay").await {
                    Ok(new_id) => {
                        let summary = ctx.store.get(new_id).map(|f| f.summary());
                        json_ok(&json!({"id": new_id, "flow": summary}))
                    }
                    Err(e) => json_err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
                };
            }
            if segs.len() == 3 && segs[1] == "export" && method == Method::GET {
                let Some(flow) = ctx.store.get(id) else {
                    return json_err(StatusCode::NOT_FOUND, "flow not found");
                };
                let snippet = match segs[2] {
                    "curl" => to_curl(&flow),
                    "fetch" => to_fetch(&flow),
                    "python" => to_python_requests(&flow),
                    _ => return json_err(StatusCode::BAD_REQUEST, "unsupported export format"),
                };
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Full::new(Bytes::from(snippet)))
                    .unwrap();
            }
        }
    }

    // Arbitrary Request Composer
    if method == Method::POST && path == "/api/compose" {
        #[derive(Deserialize)]
        struct ComposeReq {
            method: String,
            url: String,
            #[serde(default)]
            headers: Vec<HeaderEntry>,
            #[serde(default)]
            body: String,
        }
        let body = match read_json_body(req, MAX_API_JSON_BYTES).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let parsed: ComposeReq = match serde_json::from_value(body) {
            Ok(p) => p,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        return match execute_composed_request(
            &ctx,
            &parsed.method,
            &parsed.url,
            parsed.headers,
            parsed.body.into_bytes(),
            "composer",
        )
        .await
        {
            Ok(new_id) => {
                let summary = ctx.store.get(new_id).map(|f| f.summary());
                json_ok(&json!({"id": new_id, "flow": summary}))
            }
            Err(e) => json_err(StatusCode::BAD_GATEWAY, &format!("{e:#}")),
        };
    }

    // HAR 1.2 export & import
    if method == Method::GET && path == "/api/har" {
        let har = export_har(&ctx.store.all_flows());
        let bytes = serde_json::to_vec_pretty(&har).unwrap_or_default();
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json; charset=utf-8")
            .header(
                "content-disposition",
                "attachment; filename=\"vitro-session.har\"",
            )
            .body(Full::new(Bytes::from(bytes)))
            .unwrap();
    }

    if method == Method::POST && path == "/api/har" {
        let val = match read_json_body(req, MAX_API_HAR_BYTES).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let store = Arc::clone(&ctx.store);
        return match import_har(&val, || store.next_flow_id()) {
            Ok(flows) => {
                let count = flows.len();
                for fl in flows {
                    ctx.store.insert(fl);
                }
                json_ok(&json!({"imported": count}))
            }
            Err(e) => json_err(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        };
    }

    // Rules API (guarded against arbitrary map_local file reads)
    if method == Method::GET && path == "/api/rules" {
        return json_ok(&ctx.rules.list());
    }

    if method == Method::GET && path == "/api/rules/yaml" {
        return match ctx.rules.export_yaml() {
            Ok(y) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/yaml; charset=utf-8")
                .body(Full::new(Bytes::from(y)))
                .unwrap(),
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
        };
    }

    if method == Method::PUT && path == "/api/rules/yaml" {
        let raw = match read_limited_bytes(req, MAX_API_JSON_BYTES).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let yaml_str = String::from_utf8_lossy(&raw);
        return match ctx.rules.import_yaml_from_api(&yaml_str) {
            Ok(count) => {
                ctx.store.broadcast(FlowEvent::RulesUpdated);
                json_ok(&json!({"count": count}))
            }
            Err(RuleApiError::Forbidden(msg)) => json_err(StatusCode::FORBIDDEN, &msg),
            Err(RuleApiError::Invalid(msg)) => json_err(StatusCode::BAD_REQUEST, &msg),
        };
    }

    if method == Method::POST && path == "/api/rules" {
        let val = match read_json_body(req, MAX_API_JSON_BYTES).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let rule: Rule = match serde_json::from_value(val) {
            Ok(r) => r,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        return match ctx.rules.upsert_from_api(rule) {
            Ok(()) => {
                ctx.store.broadcast(FlowEvent::RulesUpdated);
                json_ok(&json!({"ok": true}))
            }
            Err(RuleApiError::Forbidden(msg)) => json_err(StatusCode::FORBIDDEN, &msg),
            Err(RuleApiError::Invalid(msg)) => json_err(StatusCode::BAD_REQUEST, &msg),
        };
    }

    if let Some(rest) = path.strip_prefix("/api/rules/") {
        if let Some(name_enc) = rest.strip_suffix("/toggle") {
            if method == Method::POST {
                let name = percent_decode_str(name_enc).decode_utf8_lossy().to_string();
                let val = match read_json_body(req, MAX_API_JSON_BYTES).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                return match ctx.rules.toggle_from_api(&name, enabled) {
                    Ok(true) => {
                        ctx.store.broadcast(FlowEvent::RulesUpdated);
                        json_ok(&json!({"ok": true}))
                    }
                    Ok(false) => json_err(StatusCode::NOT_FOUND, "rule not found"),
                    Err(RuleApiError::Forbidden(msg)) => json_err(StatusCode::FORBIDDEN, &msg),
                    Err(RuleApiError::Invalid(msg)) => json_err(StatusCode::BAD_REQUEST, &msg),
                };
            }
        } else if method == Method::DELETE {
            let name = percent_decode_str(rest).decode_utf8_lossy().to_string();
            if ctx.rules.delete(&name) {
                ctx.store.broadcast(FlowEvent::RulesUpdated);
                return json_ok(&json!({"ok": true}));
            }
            return json_err(StatusCode::NOT_FOUND, "rule not found");
        }
    }

    // Breakpoints API
    if method == Method::GET && path == "/api/breakpoints" {
        return json_ok(&ctx.store.list_breakpoints());
    }

    if let Some(rest) = path.strip_prefix("/api/breakpoints/") {
        if let Some(id_str) = rest.strip_suffix("/resolve") {
            if method == Method::POST {
                if let Ok(bp_id) = id_str.parse::<u64>() {
                    let val = match read_json_body(req, MAX_API_JSON_BYTES).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    let decision: BreakpointDecision = match serde_json::from_value(val) {
                        Ok(d) => d,
                        Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
                    };
                    if ctx.store.resolve_breakpoint(bp_id, decision) {
                        return json_ok(&json!({"ok": true}));
                    }
                    return json_err(StatusCode::NOT_FOUND, "breakpoint not found");
                }
            }
        }
    }

    // Stdio MCP Ingestion from `vitro mcp-wrap`
    if method == Method::POST && path == "/api/ingest/mcp" {
        #[derive(Deserialize)]
        struct McpIngest {
            server: String,
            method: String,
            jsonrpc_id: Option<Value>,
            params: Option<Value>,
            result: Option<Value>,
            error: Option<Value>,
            #[serde(default)]
            is_notification: bool,
            #[serde(default)]
            duration_ms: u64,
        }
        let val = match read_json_body(req, MAX_API_JSON_BYTES).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        let msg: McpIngest = match serde_json::from_value(val) {
            Ok(m) => m,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, &e.to_string()),
        };
        let req_bytes = serde_json::to_vec_pretty(&json!({
            "jsonrpc": "2.0",
            "id": msg.jsonrpc_id,
            "method": msg.method,
            "params": msg.params,
        }))
        .unwrap_or_default();
        let res_bytes = serde_json::to_vec_pretty(&json!({
            "jsonrpc": "2.0",
            "id": msg.jsonrpc_id,
            "result": msg.result,
            "error": msg.error,
        }))
        .unwrap_or_default();
        let has_err = msg.error.as_ref().map(|v| !v.is_null()).unwrap_or(false);
        let id = ctx.store.next_flow_id();
        let flow = Flow {
            id,
            kind: FlowKind::Mcp,
            state: if has_err {
                FlowState::Error
            } else {
                FlowState::Completed
            },
            method: "MCP".into(),
            scheme: "stdio".into(),
            host: msg.server.clone(),
            port: 0,
            path: format!("/{}", msg.method),
            url: format!("mcp-stdio://{}/{}", msg.server, msg.method),
            http_version: "JSON-RPC 2.0".into(),
            request_headers: vec![HeaderEntry {
                name: "x-mcp-transport".into(),
                value: "stdio".into(),
            }],
            request_size: req_bytes.len(),
            request_body: req_bytes,
            request_body_evicted: false,
            status: Some(if has_err { 500 } else { 200 }),
            reason: Some(if has_err {
                "MCP Error".into()
            } else {
                "OK".into()
            }),
            response_headers: vec![HeaderEntry {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            response_size: res_bytes.len(),
            response_body: res_bytes,
            response_body_evicted: false,
            content_type: Some("application/json".into()),
            timing: HttpTiming {
                started_at: Utc::now(),
                ttfb_ms: Some(msg.duration_ms),
                total_ms: Some(msg.duration_ms),
                ..Default::default()
            },
            error: if has_err {
                Some(serde_json::to_string(&msg.error).unwrap_or_default())
            } else {
                None
            },
            matched_rules: Vec::new(),
            ws_frames: Vec::new(),
            llm: None,
            mcp: Some(McpInfo {
                transport: "stdio".into(),
                method: Some(msg.method),
                jsonrpc_id: msg.jsonrpc_id,
                params: msg.params,
                result: msg.result,
                error: msg.error,
                is_notification: msg.is_notification,
            }),
            graphql: None,
            jwts: Vec::new(),
            grpc_decoded: None,
            tags: vec!["mcp".into(), "stdio".into()],
        };
        ctx.store.insert(flow);
        return json_ok(&json!({"id": id}));
    }

    json_err(StatusCode::NOT_FOUND, "not found")
}

fn handle_api_ws(req: Request<Incoming>, ctx: Arc<ProxyContext>) -> Response<Full<Bytes>> {
    let key = match req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
    {
        Some(k) => k.to_string(),
        None => return json_err(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key"),
    };
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());

    let mut rx = ctx.store.subscribe();
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let ws =
                WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
            let (mut sink, mut stream) = ws.split();
            let read_task = tokio::spawn(async move {
                while let Some(Ok(msg)) = stream.next().await {
                    if matches!(msg, WsMessage::Close(_)) {
                        break;
                    }
                }
            });
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Ok(txt) = serde_json::to_string(&ev) {
                            if sink.send(WsMessage::Text(txt)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            read_task.abort();
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-accept", accept)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

async fn read_limited_bytes(
    req: Request<Incoming>,
    max_bytes: usize,
) -> std::result::Result<Bytes, Response<Full<Bytes>>> {
    match Limited::new(req.into_body(), max_bytes).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(_) => Err(json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("request body exceeds limit ({max_bytes} bytes)"),
        )),
    }
}

async fn read_json_body(
    req: Request<Incoming>,
    max_bytes: usize,
) -> std::result::Result<Value, Response<Full<Bytes>>> {
    let bytes = read_limited_bytes(req, max_bytes).await?;
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, &format!("invalid JSON body: {e}")))
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dk = percent_decode_str(k).decode_utf8_lossy().to_string();
            let dv = percent_decode_str(v).decode_utf8_lossy().to_string();
            map.insert(dk, dv);
        }
    }
    map
}

fn json_ok<T: serde::Serialize>(val: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn json_err(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

/// Generate a 256-bit cryptographically random hex session token from OS entropy.
pub fn generate_session_token() -> Result<String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable for session token: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}
