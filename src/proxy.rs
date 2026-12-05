//! High-performance pure-Rust HTTP/1.1, HTTP/2, HTTPS MITM & WebSocket proxy engine.
//!
//! Architecture highlights:
//! - Pooled keep-alive HTTP/1.1 + HTTP/2 upstream client (`hyper-util` + `hyper-rustls`),
//!   plus cleartext HTTP/2 (`h2c`) pooling for local gRPC services.
//! - Optional corporate upstream proxy chaining (`--upstream-proxy`).
//! - Zero-lag streaming pass-through for SSE, NDJSON, gRPC (preserving HTTP/2 trailers),
//!   and large uploads/downloads exceeding `MAX_SINGLE_BODY_CAPTURE` (prevents OOM).
//! - Automatic gzip/deflate/brotli decompression before rule-based body replacement.

use crate::ca::CertificateAuthority;
use crate::decoders::{decode_body_bytes, decode_grpc_or_protobuf, extract_jwts, parse_graphql};
use crate::llm::analyze_flow;
use crate::model::{
    BreakpointAction, BreakpointPhase, Flow, FlowKind, FlowState, HeaderEntry, HttpTiming,
    WsDirection, WsFrame,
};
use crate::rules::{guess_content_type, RuleAction, RuleEngine};
use crate::store::{FlowStore, MAX_SINGLE_BODY_CAPTURE, STREAMING_PREVIEW_CAPTURE};
use anyhow::{Context, Result};
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;
use sha1::{Digest as Sha1Digest, Sha1};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

pub type ProxyBody = BoxBody<Bytes, std::io::Error>;

const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MAP_LOCAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WS_FRAME_CAPTURE: usize = 64 * 1024;
const MAX_PROXY_HOPS: u8 = 4;

pub struct ProxyContext {
    pub ca: Arc<CertificateAuthority>,
    pub store: Arc<FlowStore>,
    pub rules: Arc<RuleEngine>,
    pub upstream_tls: Arc<rustls::ClientConfig>,
    pub pooled_client: Client<HttpsConnector<HttpConnector>, ProxyBody>,
    pub h2c_client: Client<HttpConnector, ProxyBody>,
    pub upstream_proxy: Option<String>,
    pub proxy_addr: String,
    pub ui_addr: String,
    pub api_token: String,
}

impl ProxyContext {
    pub fn build_upstream_tls(insecure_upstream: bool) -> Arc<rustls::ClientConfig> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let cfg = if insecure_upstream {
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth()
        } else {
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };
        // Note: `hyper-rustls` populates ALPN `["h2", "http/1.1"]` via `.enable_http1().enable_http2()`.
        Arc::new(cfg)
    }

    pub fn build_pooled_clients(
        upstream_tls: &Arc<rustls::ClientConfig>,
    ) -> (
        Client<HttpsConnector<HttpConnector>, ProxyBody>,
        Client<HttpConnector, ProxyBody>,
    ) {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(Duration::from_secs(15)));

        let https = HttpsConnectorBuilder::new()
            .with_tls_config((**upstream_tls).clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);

        let pooled = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(16)
            .http2_adaptive_window(true)
            .build(https);

        let mut h2c_conn = HttpConnector::new();
        h2c_conn.set_nodelay(true);
        h2c_conn.set_connect_timeout(Some(Duration::from_secs(15)));
        let h2c = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(16)
            .http2_only(true)
            .http2_adaptive_window(true)
            .build(h2c_conn);

        (pooled, h2c)
    }
}

/// Optional verifier used strictly when the user explicitly passes `--insecure-upstream`
/// to debug local self-signed dev servers.
#[derive(Debug)]
struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub async fn run_proxy_server(listener: TcpListener, ctx: Arc<ProxyContext>) -> Result<()> {
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let ctx = Arc::clone(&ctx);

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req: Request<Incoming>| {
                let ctx = Arc::clone(&ctx);
                async move { Ok::<_, Infallible>(handle_top_level(req, ctx).await) }
            });

            let mut builder = AutoServerBuilder::new(TokioExecutor::new());
            builder.http1().preserve_header_case(true);
            builder.http1().title_case_headers(false);
            let _ = builder.serve_connection_with_upgrades(io, service).await;
        });
    }
}

async fn handle_top_level(req: Request<Incoming>, ctx: Arc<ProxyContext>) -> Response<ProxyBody> {
    if req.method() == Method::CONNECT {
        return handle_connect(req, ctx).await;
    }

    let uri = req.uri().clone();
    let host_port = extract_host_port(&uri, req.headers(), "http");
    let (host, port) = match host_port {
        Some(hp) => hp,
        None => {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "text/plain",
                "Vitro proxy expects an absolute URI or Host header.\n",
            );
        }
    };

    if is_onboarding_host(&host) {
        return serve_onboarding(&uri, &ctx);
    }

    handle_http_request(req, ctx, "http", host, port, false).await
}

async fn handle_connect(req: Request<Incoming>, ctx: Arc<ProxyContext>) -> Response<ProxyBody> {
    let authority = match req.uri().authority() {
        Some(a) => a.to_string(),
        None => {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "text/plain",
                "Missing CONNECT authority",
            );
        }
    };
    let (host, port) = split_host_port(&authority, 443);
    if !is_valid_connect_host(&host) {
        return plain_response(
            StatusCode::BAD_REQUEST,
            "text/plain",
            "Invalid CONNECT host",
        );
    }
    if is_proxy_self_target(&host, port, &ctx.proxy_addr) {
        return plain_response(
            StatusCode::LOOP_DETECTED,
            "text/plain",
            "Vitro refused recursive CONNECT loop to its own proxy listener.\n",
        );
    }

    if ctx.rules.should_passthrough(&host) {
        let upstream_proxy = ctx.upstream_proxy.clone();
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let mut client = TokioIo::new(upgraded);
                let server_res = match upstream_proxy {
                    Some(ref up) => connect_via_upstream_proxy(up, &host, port).await,
                    None => tokio::time::timeout(
                        CONNECT_HANDSHAKE_TIMEOUT,
                        TcpStream::connect((host.as_str(), port)),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("passthrough connect timeout"))
                    .and_then(|r| r.map_err(anyhow::Error::from)),
                };
                if let Ok(mut server) = server_res {
                    let _ = server.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            }
        });
        return empty_response(StatusCode::OK);
    }

    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(req).await {
            Ok(u) => u,
            Err(_) => return,
        };
        let mut client_io = TokioIo::new(upgraded);

        // Peek the first byte with a handshake timeout to prevent Slowloris stalls.
        let mut first = [0u8; 1];
        if tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, client_io.read_exact(&mut first))
            .await
            .map_or(true, |r| r.is_err())
        {
            return;
        }
        let prefixed = PrefixedStream {
            prefix: Some(first[0]),
            inner: client_io,
        };

        if first[0] == 0x16 {
            let server_cfg = match ctx.ca.server_config_for_host(&host) {
                Ok(c) => c,
                Err(_) => return,
            };
            let acceptor = TlsAcceptor::from(server_cfg);
            let tls_stream =
                match tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, acceptor.accept(prefixed))
                    .await
                {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
            let io = TokioIo::new(tls_stream);
            let h = host.clone();
            let c = Arc::clone(&ctx);
            let svc = service_fn(move |inner_req: Request<Incoming>| {
                let c = Arc::clone(&c);
                let h = h.clone();
                async move {
                    Ok::<_, Infallible>(
                        handle_http_request(inner_req, c, "https", h, port, true).await,
                    )
                }
            });
            let mut builder = AutoServerBuilder::new(TokioExecutor::new());
            builder.http1().preserve_header_case(true);
            let _ = builder.serve_connection_with_upgrades(io, svc).await;
        } else {
            let io = TokioIo::new(prefixed);
            let h = host.clone();
            let c = Arc::clone(&ctx);
            let svc = service_fn(move |inner_req: Request<Incoming>| {
                let c = Arc::clone(&c);
                let h = h.clone();
                async move {
                    Ok::<_, Infallible>(
                        handle_http_request(inner_req, c, "http", h, port, true).await,
                    )
                }
            });
            let mut builder = AutoServerBuilder::new(TokioExecutor::new());
            builder.http1().preserve_header_case(true);
            let _ = builder.serve_connection_with_upgrades(io, svc).await;
        }
    });

    empty_response(StatusCode::OK)
}

async fn handle_http_request(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    scheme: &str,
    default_host: String,
    default_port: u16,
    from_connect: bool,
) -> Response<ProxyBody> {
    if is_websocket_upgrade(req.headers()) {
        return handle_websocket(req, ctx, scheme, default_host, default_port, from_connect).await;
    }

    let started = Instant::now();
    let started_at = Utc::now();
    let incoming_version = req.version();
    let mut method = req.method().clone();
    let http_version = format_http_version(incoming_version);
    // Inside a CONNECT tunnel, preserve the tunnel's TCP target even when a custom `Host` vhost header is sent.
    let (host, port) = if from_connect {
        (default_host, default_port)
    } else {
        extract_host_port(req.uri(), req.headers(), scheme).unwrap_or((default_host, default_port))
    };

    // Guard against recursive proxy loops (`508 Loop Detected`)
    let hop_count = req
        .headers()
        .get("x-vitro-hop")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(0);
    if hop_count >= MAX_PROXY_HOPS || is_proxy_self_target(&host, port, &ctx.proxy_addr) {
        return plain_response(
            StatusCode::LOOP_DETECTED,
            "text/plain",
            "Vitro detected a recursive proxy loop targeting its own listener.\n",
        );
    }

    let mut path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut full_url = build_url(scheme, &host, port, &path);

    let mut req_headers = header_map_to_vec(req.headers());
    let req_ct = Flow::get_header(&req_headers, "content-type").map(|s| s.to_string());
    let is_grpc = req_ct
        .as_deref()
        .map(|s| s.to_ascii_lowercase().contains("application/grpc"))
        .unwrap_or(false);

    let matched = ctx
        .rules
        .matching_rules(method.as_str(), &host, &path, &full_url);
    let matched_names: Vec<String> = matched.iter().map(|r| r.name.clone()).collect();

    let is_short_circuit = matched.iter().any(|r| {
        matches!(
            r.action,
            RuleAction::Block { .. } | RuleAction::Mock { .. } | RuleAction::MapLocal { .. }
        )
    });
    let needs_buffered_req = matched.iter().any(|r| {
        matches!(
            r.action,
            RuleAction::Breakpoint { .. }
                | RuleAction::Modify {
                    replace_request_body: Some(_),
                    ..
                }
        )
    });

    let declared_req_len = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());

    let stream_large_req = !is_short_circuit
        && !needs_buffered_req
        && (declared_req_len
            .map(|n| n > MAX_SINGLE_BODY_CAPTURE)
            .unwrap_or(true)
            && !matches!(
                method,
                Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS
            ));

    let flow_id = ctx.store.next_flow_id();

    let initial_kind = if is_grpc {
        FlowKind::Grpc
    } else if scheme == "https" {
        FlowKind::Https
    } else {
        FlowKind::Http
    };

    // Read small/buffered request bodies up front (strictly bounded to prevent OOM).
    // For short-circuit Block/Mock/MapLocal rules, skip reading potentially huge bodies altogether.
    let (mut req_body_opt, pending_stream_body): (Option<Vec<u8>>, Option<Incoming>) =
        if is_short_circuit {
            (Some(Vec::new()), None)
        } else if stream_large_req {
            (None, Some(req.into_body()))
        } else {
            match Limited::new(req.into_body(), MAX_SINGLE_BODY_CAPTURE)
                .collect()
                .await
            {
                Ok(b) => (Some(b.to_bytes().to_vec()), None),
                Err(e) => {
                    let msg = e.to_string();
                    let status = if msg.contains("length limit exceeded") {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_GATEWAY
                    };
                    return plain_response(
                        status,
                        "text/plain",
                        &format!("Failed to read request body: {msg}"),
                    );
                }
            }
        };

    let initial_req_bytes = req_body_opt.as_deref().unwrap_or(&[]);
    let mut flow = Flow {
        id: flow_id,
        kind: initial_kind,
        state: FlowState::Active,
        method: method.to_string(),
        scheme: scheme.to_string(),
        host: host.clone(),
        port,
        path: path.clone(),
        url: full_url.clone(),
        http_version: http_version.clone(),
        request_size: declared_req_len.unwrap_or(initial_req_bytes.len()),
        request_headers: req_headers.clone(),
        request_body: truncate_capture(initial_req_bytes),
        request_body_evicted: declared_req_len
            .map(|n| n > MAX_SINGLE_BODY_CAPTURE)
            .unwrap_or(false)
            || initial_req_bytes.len() > MAX_SINGLE_BODY_CAPTURE,
        status: None,
        reason: None,
        response_headers: Vec::new(),
        response_body: Vec::new(),
        response_body_evicted: false,
        response_size: 0,
        content_type: None,
        timing: HttpTiming {
            started_at,
            ..Default::default()
        },
        error: None,
        matched_rules: matched_names,
        ws_frames: Vec::new(),
        llm: None,
        mcp: None,
        graphql: parse_graphql(req_ct.as_deref(), initial_req_bytes),
        jwts: extract_jwts(&req_headers),
        grpc_decoded: decode_grpc_or_protobuf(req_ct.as_deref(), initial_req_bytes),
        tags: Vec::new(),
    };
    analyze_flow(&mut flow);
    // Insert flow BEFORE spawning any background streaming task (eliminates update-before-insert race).
    ctx.store.insert(flow);

    let streamed_req_body: Option<ProxyBody> = pending_stream_body.map(|mut incoming| {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
        let store = Arc::clone(&ctx.store);
        let req_ct_for_stream = req_ct.clone();
        let req_cap = if declared_req_len
            .map(|n| n > MAX_SINGLE_BODY_CAPTURE)
            .unwrap_or(false)
        {
            STREAMING_PREVIEW_CAPTURE
        } else {
            MAX_SINGLE_BODY_CAPTURE
        };
        tokio::spawn(async move {
            let mut preview = Vec::new();
            let mut total = 0usize;
            while let Some(frame_res) = incoming.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            total += data.len();
                            if preview.len() < req_cap {
                                let take = (req_cap - preview.len()).min(data.len());
                                preview.extend_from_slice(&data[..take]);
                            }
                        }
                        if tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                        break;
                    }
                }
            }
            let gql = parse_graphql(req_ct_for_stream.as_deref(), &preview);
            let grpc = decode_grpc_or_protobuf(req_ct_for_stream.as_deref(), &preview);
            store.update(flow_id, |f| {
                f.request_body = preview;
                f.request_size = total;
                f.request_body_evicted = total > req_cap;
                if f.graphql.is_none() {
                    f.graphql = gql;
                }
                if f.grpc_decoded.is_none() {
                    f.grpc_decoded = grpc;
                }
            });
            reanalyze_flow_lock_free(&store, flow_id);
        });
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        BodyExt::boxed(StreamBody::new(stream))
    });

    // 1. Evaluate request-phase rules
    let mut target_scheme = scheme.to_string();
    let mut target_host = host.clone();
    let mut target_port = port;
    let mut response_modifiers = Vec::new();
    let mut breakpoint_response_rule: Option<String> = None;

    for rule in &matched {
        match &rule.action {
            RuleAction::Block { status, body } => {
                let st = StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN);
                let body_bytes = if body.is_empty() {
                    b"Blocked by Vitro rule".to_vec()
                } else {
                    body.as_bytes().to_vec()
                };
                finalize_synthetic_flow(
                    &ctx.store,
                    flow_id,
                    FlowState::Blocked,
                    st,
                    &[],
                    &body_bytes,
                    started,
                );
                return bytes_response(
                    st,
                    vec![("content-type".into(), "text/plain".into())],
                    body_bytes,
                );
            }
            RuleAction::Mock {
                status,
                headers,
                body,
            } => {
                let st = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
                let hdrs: Vec<(String, String)> = headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let body_bytes = body.as_bytes().to_vec();
                finalize_synthetic_flow(
                    &ctx.store,
                    flow_id,
                    FlowState::Mocked,
                    st,
                    &hdrs,
                    &body_bytes,
                    started,
                );
                return bytes_response(st, hdrs, body_bytes);
            }
            RuleAction::MapLocal {
                file_path,
                content_type,
            } => {
                if let Ok(meta) = tokio::fs::metadata(file_path).await {
                    if meta.len() > MAX_MAP_LOCAL_BYTES {
                        let msg = format!(
                            "Vitro map_local refused {file_path}: file exceeds {} MB cap",
                            MAX_MAP_LOCAL_BYTES / (1024 * 1024)
                        )
                        .into_bytes();
                        finalize_synthetic_flow(
                            &ctx.store,
                            flow_id,
                            FlowState::Error,
                            StatusCode::PAYLOAD_TOO_LARGE,
                            &[],
                            &msg,
                            started,
                        );
                        return bytes_response(StatusCode::PAYLOAD_TOO_LARGE, vec![], msg);
                    }
                }
                match tokio::fs::read(file_path).await {
                    Ok(file_bytes) => {
                        let ct = content_type
                            .clone()
                            .unwrap_or_else(|| guess_content_type(file_path).to_string());
                        let hdrs = vec![("content-type".into(), ct)];
                        finalize_synthetic_flow(
                            &ctx.store,
                            flow_id,
                            FlowState::Mocked,
                            StatusCode::OK,
                            &hdrs,
                            &file_bytes,
                            started,
                        );
                        return bytes_response(StatusCode::OK, hdrs, file_bytes);
                    }
                    Err(e) => {
                        let msg =
                            format!("Vitro map_local failed to read {file_path}: {e}").into_bytes();
                        finalize_synthetic_flow(
                            &ctx.store,
                            flow_id,
                            FlowState::Error,
                            StatusCode::NOT_FOUND,
                            &[],
                            &msg,
                            started,
                        );
                        return bytes_response(StatusCode::NOT_FOUND, vec![], msg);
                    }
                }
            }
            RuleAction::MapRemote { target } => {
                if let Ok(parsed) = url::Url::parse(target) {
                    target_scheme = parsed.scheme().to_string();
                    if let Some(h) = parsed.host_str() {
                        target_host = h.to_string();
                    }
                    target_port = parsed
                        .port_or_known_default()
                        .unwrap_or(if target_scheme == "https" { 443 } else { 80 });
                    let base = parsed.path().trim_end_matches('/');
                    if !base.is_empty() && base != "/" {
                        path = format!("{base}{path}");
                    }
                    full_url = build_url(&target_scheme, &target_host, target_port, &path);
                    set_header_vec(
                        &mut req_headers,
                        "host",
                        &host_header_val(&target_host, target_port, &target_scheme),
                    );
                }
            }
            RuleAction::Modify {
                set_request_headers,
                remove_request_headers,
                replace_request_body,
                ..
            } => {
                for rm in remove_request_headers {
                    req_headers.retain(|h| !h.name.eq_ignore_ascii_case(rm));
                }
                for (k, v) in set_request_headers {
                    set_header_vec(&mut req_headers, k, v);
                }
                if let (Some(rep), Some(body)) = (replace_request_body, req_body_opt.as_mut()) {
                    let enc =
                        Flow::get_header(&req_headers, "content-encoding").map(|s| s.to_string());
                    let decoded = decode_body_bytes(body, enc.as_deref());
                    if let Ok(s) = std::str::from_utf8(&decoded) {
                        *body = s.replace(&rep.find, &rep.replace).into_bytes();
                        req_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
                        set_header_vec(&mut req_headers, "content-length", &body.len().to_string());
                    }
                }
                response_modifiers.push(rule.action.clone());
            }
            RuleAction::Chaos {
                delay_ms,
                jitter_ms,
                fail_rate,
                fail_status,
                fail_body,
            } => {
                let extra = if *jitter_ms > 0 {
                    pseudo_random_u64(flow_id) % jitter_ms.saturating_add(1).max(1)
                } else {
                    0
                };
                let wait = delay_ms.saturating_add(extra);
                if wait > 0 {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
                if *fail_rate > 0.0 {
                    let sample =
                        (pseudo_random_u64(flow_id.wrapping_mul(31)) % 10_000) as f64 / 10_000.0;
                    if sample < *fail_rate {
                        let st = StatusCode::from_u16(*fail_status)
                            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                        let b = if fail_body.is_empty() {
                            b"{\"error\":\"simulated chaos failure\"}".to_vec()
                        } else {
                            fail_body.as_bytes().to_vec()
                        };
                        let hdrs = vec![("content-type".into(), "application/json".into())];
                        finalize_synthetic_flow(
                            &ctx.store,
                            flow_id,
                            FlowState::Mocked,
                            st,
                            &hdrs,
                            &b,
                            started,
                        );
                        return bytes_response(st, hdrs, b);
                    }
                }
            }
            RuleAction::Breakpoint { phase } => {
                let p = phase.to_ascii_lowercase();
                if p == "request" || p == "both" {
                    let cur_body = req_body_opt.as_deref().unwrap_or(&[]);
                    let decision = ctx
                        .store
                        .wait_breakpoint(
                            flow_id,
                            BreakpointPhase::Request,
                            rule.name.clone(),
                            method.to_string(),
                            full_url.clone(),
                            None,
                            req_headers.clone(),
                            String::from_utf8_lossy(cur_body).to_string(),
                        )
                        .await;
                    if decision.action == BreakpointAction::Drop {
                        let msg = b"Request aborted at Vitro breakpoint".to_vec();
                        finalize_synthetic_flow(
                            &ctx.store,
                            flow_id,
                            FlowState::Blocked,
                            StatusCode::BAD_GATEWAY,
                            &[],
                            &msg,
                            started,
                        );
                        return bytes_response(StatusCode::BAD_GATEWAY, vec![], msg);
                    }
                    if let Some(m) = decision
                        .method
                        .and_then(|s| Method::from_bytes(s.as_bytes()).ok())
                    {
                        method = m;
                    }
                    if let Some(u) = decision.url {
                        if let Ok(parsed) = url::Url::parse(&u) {
                            target_scheme = parsed.scheme().to_string();
                            if let Some(h) = parsed.host_str() {
                                target_host = h.to_string();
                            }
                            target_port = parsed
                                .port_or_known_default()
                                .unwrap_or(if target_scheme == "https" { 443 } else { 80 });
                            path = match parsed.query() {
                                Some(q) => format!("{}?{}", parsed.path(), q),
                                None => parsed.path().to_string(),
                            };
                            full_url = u;
                        }
                    }
                    if let Some(h) = decision.headers {
                        req_headers = h;
                    }
                    if let Some(b) = decision.body {
                        let new_bytes = b.into_bytes();
                        req_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
                        set_header_vec(
                            &mut req_headers,
                            "content-length",
                            &new_bytes.len().to_string(),
                        );
                        req_body_opt = Some(new_bytes);
                    }
                    let updated_bytes = req_body_opt.as_deref().unwrap_or(&[]);
                    ctx.store.update(flow_id, |f| {
                        f.state = FlowState::Active;
                        f.method = method.to_string();
                        f.url = full_url.clone();
                        f.request_headers = req_headers.clone();
                        f.request_body = truncate_capture(updated_bytes);
                        f.request_size = updated_bytes.len();
                    });
                }
                if p == "response" || p == "both" {
                    breakpoint_response_rule = Some(rule.name.clone());
                }
            }
            RuleAction::Passthrough => {}
        }
    }

    // Check loop again after MapRemote / Breakpoint URL rewrites
    if is_proxy_self_target(&target_host, target_port, &ctx.proxy_addr) {
        let msg = "Vitro refused recursive loop after rule/breakpoint redirect";
        ctx.store.update(flow_id, |f| {
            f.state = FlowState::Error;
            f.error = Some(msg.into());
            f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
        });
        return plain_response(StatusCode::LOOP_DETECTED, "text/plain", msg);
    }

    // 2. Forward request via pooled HTTP/1.1 + HTTP/2 client (or corporate upstream proxy)
    let is_head_req = method == Method::HEAD;
    set_header_vec(
        &mut req_headers,
        "x-vitro-hop",
        &(hop_count + 1).to_string(),
    );
    let outgoing_body: ProxyBody = match streamed_req_body {
        Some(stream_body) => stream_body,
        None => {
            let bytes = req_body_opt.unwrap_or_default();
            BodyExt::boxed(Full::new(Bytes::from(bytes)).map_err(|never| match never {}))
        }
    };

    let prefer_h2c = target_scheme == "http" && (incoming_version == Version::HTTP_2 || is_grpc);
    let upstream_result = forward_upstream(
        &ctx,
        &target_scheme,
        &target_host,
        target_port,
        method,
        &path,
        &req_headers,
        outgoing_body,
        prefer_h2c,
    )
    .await;

    let (upstream_resp, connect_ms, tls_ms) = match upstream_result {
        Ok(res) => res,
        Err(err) => {
            let err_str = format!("{err:#}");
            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Error;
                f.error = Some(err_str.clone());
                f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
            });
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "text/plain",
                &format!("Vitro upstream error: {err_str}\n"),
            );
        }
    };

    let ttfb_ms = started.elapsed().as_millis() as u64;
    let mut status = upstream_resp.status();
    let mut res_headers = header_map_to_vec(upstream_resp.headers());
    strip_hop_by_hop(&mut res_headers);

    for action in &response_modifiers {
        if let RuleAction::Modify {
            set_response_headers,
            remove_response_headers,
            ..
        } = action
        {
            for rm in remove_response_headers {
                res_headers.retain(|h| !h.name.eq_ignore_ascii_case(rm));
            }
            for (k, v) in set_response_headers {
                set_header_vec(&mut res_headers, k, v);
            }
        }
    }

    let content_type = Flow::get_header(&res_headers, "content-type").map(|s| s.to_string());
    let declared_res_len =
        Flow::get_header(&res_headers, "content-length").and_then(|s| s.parse::<usize>().ok());
    let has_body_rewrite = response_modifiers.iter().any(|a| {
        matches!(
            a,
            RuleAction::Modify {
                replace_response_body: Some(_),
                ..
            }
        )
    });

    let ct_lower = content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    let is_sse_or_ndjson =
        ct_lower.contains("text/event-stream") || ct_lower.contains("application/x-ndjson");
    let is_grpc_res = ct_lower.contains("application/grpc");
    let is_huge_res = declared_res_len
        .map(|n| n > MAX_SINGLE_BODY_CAPTURE)
        .unwrap_or(false);
    let is_chunked_unknown = declared_res_len.is_none()
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED;

    let use_streaming_pass = (is_sse_or_ndjson || is_grpc_res || is_huge_res || is_chunked_unknown)
        && breakpoint_response_rule.is_none()
        && !has_body_rewrite;

    // Zero-lag streaming pass-through (SSE, LLM streams, gRPC with trailers, huge downloads)
    if use_streaming_pass {
        ctx.store.update(flow_id, |f| {
            f.status = Some(status.as_u16());
            f.reason = status.canonical_reason().map(|s| s.to_string());
            f.response_headers = res_headers.clone();
            f.content_type = content_type.clone();
            f.timing.connect_ms = Some(connect_ms);
            f.timing.tls_ms = tls_ms;
            f.timing.ttfb_ms = Some(ttfb_ms);
            if is_grpc_res {
                f.kind = FlowKind::Grpc;
            } else if is_sse_or_ndjson && (f.kind == FlowKind::Http || f.kind == FlowKind::Https) {
                f.kind = FlowKind::Sse;
            }
        });

        let cap_limit = if is_huge_res {
            STREAMING_PREVIEW_CAPTURE
        } else {
            MAX_SINGLE_BODY_CAPTURE
        };

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(64);
        let store = Arc::clone(&ctx.store);
        let res_ct_clone = content_type.clone();
        let mut incoming_body = upstream_resp.into_body();

        tokio::spawn(async move {
            let mut captured = Vec::new();
            let mut captured_trailers: Vec<HeaderEntry> = Vec::new();
            let mut total_bytes = 0usize;
            let mut last_flush = Instant::now();

            while let Some(next_frame) = incoming_body.frame().await {
                match next_frame {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            total_bytes += data.len();
                            if captured.len() < cap_limit {
                                let remaining = cap_limit - captured.len();
                                captured.extend_from_slice(&data[..data.len().min(remaining)]);
                            }
                        } else if let Some(trailers) = frame.trailers_ref() {
                            for (k, v) in trailers.iter() {
                                captured_trailers.push(HeaderEntry {
                                    name: format!("trailer:{}", k.as_str()),
                                    value: String::from_utf8_lossy(v.as_bytes()).to_string(),
                                });
                            }
                        }
                        if tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                        if is_sse_or_ndjson && last_flush.elapsed().as_millis() >= 250 {
                            let snap = captured.clone();
                            store.update(flow_id, |f| {
                                f.response_body = snap;
                                f.response_size = total_bytes;
                                f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
                            });
                            last_flush = Instant::now();
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                        break;
                    }
                }
            }

            let grpc_dec = decode_grpc_or_protobuf(res_ct_clone.as_deref(), &captured);
            store.update(flow_id, |f| {
                f.state = FlowState::Completed;
                f.response_body = captured;
                f.response_size = total_bytes;
                f.response_body_evicted = total_bytes > cap_limit;
                f.response_headers.extend(captured_trailers);
                f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
                if f.grpc_decoded.is_none() {
                    f.grpc_decoded = grpc_dec;
                }
            });
            reanalyze_flow_lock_free(&store, flow_id);
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let boxed: ProxyBody = BodyExt::boxed(StreamBody::new(stream));
        return build_hyper_response(status, &res_headers, boxed);
    }

    // Standard buffered response path (bounded at 8 MB to prevent OOM on rule-buffered bodies)
    let collected = match Limited::new(upstream_resp.into_body(), MAX_SINGLE_BODY_CAPTURE * 2)
        .collect()
        .await
    {
        Ok(c) => c,
        Err(e) => {
            let err_str = format!("Failed reading upstream response body: {e}");
            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Error;
                f.error = Some(err_str.clone());
                f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
            });
            return plain_response(StatusCode::BAD_GATEWAY, "text/plain", &err_str);
        }
    };
    let trailers = collected.trailers().cloned();
    let mut res_body = collected.to_bytes().to_vec();

    // Transparently decompress gzip/deflate/br BEFORE applying text replacements!
    for action in &response_modifiers {
        if let RuleAction::Modify {
            replace_response_body: Some(rep),
            ..
        } = action
        {
            let enc = Flow::get_header(&res_headers, "content-encoding").map(|s| s.to_string());
            let decoded = decode_body_bytes(&res_body, enc.as_deref());
            if let Ok(s) = std::str::from_utf8(&decoded) {
                res_body = s.replace(&rep.find, &rep.replace).into_bytes();
                res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
                res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
            }
        }
    }

    if let Some(rule_name) = breakpoint_response_rule {
        let enc = Flow::get_header(&res_headers, "content-encoding").map(|s| s.to_string());
        let readable = decode_body_bytes(&res_body, enc.as_deref());
        let decision = ctx
            .store
            .wait_breakpoint(
                flow_id,
                BreakpointPhase::Response,
                rule_name,
                method_from_store(&ctx.store, flow_id),
                full_url.clone(),
                Some(status.as_u16()),
                res_headers.clone(),
                String::from_utf8_lossy(&readable).to_string(),
            )
            .await;
        if decision.action == BreakpointAction::Drop {
            let msg = b"Response aborted at Vitro breakpoint".to_vec();
            finalize_synthetic_flow(
                &ctx.store,
                flow_id,
                FlowState::Blocked,
                StatusCode::BAD_GATEWAY,
                &[],
                &msg,
                started,
            );
            return bytes_response(StatusCode::BAD_GATEWAY, vec![], msg);
        }
        if let Some(st) = decision.status.and_then(|c| StatusCode::from_u16(c).ok()) {
            status = st;
        }
        if let Some(h) = decision.headers {
            res_headers = h;
        }
        if let Some(b) = decision.body {
            res_body = b.into_bytes();
            res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
            res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
        }
    }

    let total_ms = started.elapsed().as_millis() as u64;
    let res_size = res_body.len();
    let res_ct_final = Flow::get_header(&res_headers, "content-type").map(|s| s.to_string());
    let captured_res = truncate_capture(&res_body);
    let mut stored_headers = res_headers.clone();
    if let Some(ref tr) = trailers {
        for (k, v) in tr.iter() {
            stored_headers.push(HeaderEntry {
                name: format!("trailer:{}", k.as_str()),
                value: String::from_utf8_lossy(v.as_bytes()).to_string(),
            });
        }
    }

    let grpc_dec = decode_grpc_or_protobuf(res_ct_final.as_deref(), &captured_res);
    ctx.store.update(flow_id, |f| {
        f.state = FlowState::Completed;
        f.status = Some(status.as_u16());
        f.reason = status.canonical_reason().map(|s| s.to_string());
        f.response_headers = stored_headers;
        f.response_body = captured_res;
        f.response_size = res_size;
        f.content_type = res_ct_final.clone();
        f.timing.connect_ms = Some(connect_ms);
        f.timing.tls_ms = tls_ms;
        f.timing.ttfb_ms = Some(ttfb_ms);
        f.timing.total_ms = Some(total_ms);
        if f.grpc_decoded.is_none() {
            f.grpc_decoded = grpc_dec;
        }
    });
    reanalyze_flow_lock_free(&ctx.store, flow_id);

    // RFC 9110 §8.6: never overwrite Content-Length on HEAD/304, never emit Content-Length on 1xx/204
    let omit_body_cl = is_head_req
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;

    if let Some(tr) = trailers {
        let frames = vec![
            Ok(Frame::data(Bytes::from(res_body))),
            Ok(Frame::trailers(tr)),
        ];
        let body: ProxyBody = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(frames)));
        res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
        build_hyper_response(status, &res_headers, body)
    } else {
        if status.is_informational() || status == StatusCode::NO_CONTENT {
            res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
        } else if !omit_body_cl {
            set_header_vec(
                &mut res_headers,
                "content-length",
                &res_body.len().to_string(),
            );
        }
        let out_bytes = if omit_body_cl { Vec::new() } else { res_body };
        let body: ProxyBody =
            BodyExt::boxed(Full::new(Bytes::from(out_bytes)).map_err(|never| match never {}));
        build_hyper_response(status, &res_headers, body)
    }
}

/// Replay or compose an arbitrary HTTP/HTTPS request directly through the engine,
/// recording it in `FlowStore` like normal traffic.
pub async fn execute_composed_request(
    ctx: &Arc<ProxyContext>,
    method_str: &str,
    url_str: &str,
    headers: Vec<HeaderEntry>,
    body: Vec<u8>,
    tag: &str,
) -> Result<u64> {
    let parsed = url::Url::parse(url_str).context("invalid target URL")?;
    let scheme = parsed.scheme().to_string();
    let host = strip_brackets(parsed.host_str().context("URL missing host")?).to_string();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    if is_proxy_self_target(&host, port, &ctx.proxy_addr) {
        anyhow::bail!("refused composed request targeting Vitro's own proxy listener");
    }
    let path = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };
    let method = Method::from_bytes(method_str.as_bytes()).context("invalid HTTP method")?;

    let started = Instant::now();
    let started_at = Utc::now();
    let flow_id = ctx.store.next_flow_id();

    let mut req_headers = headers;
    // Strip stale framing/encoding headers so Edit & Resend and Replay never mismatch `body.len()`.
    req_headers.retain(|h| {
        !matches!(
            h.name.to_ascii_lowercase().as_str(),
            "content-length" | "transfer-encoding" | "content-encoding"
        )
    });
    if !body.is_empty() {
        set_header_vec(&mut req_headers, "content-length", &body.len().to_string());
    }
    if Flow::get_header(&req_headers, "host").is_none() {
        set_header_vec(
            &mut req_headers,
            "host",
            &host_header_val(&host, port, &scheme),
        );
    }

    let req_ct = Flow::get_header(&req_headers, "content-type").map(|s| s.to_string());
    let mut flow = Flow {
        id: flow_id,
        kind: if scheme == "https" {
            FlowKind::Https
        } else {
            FlowKind::Http
        },
        state: FlowState::Active,
        method: method.to_string(),
        scheme: scheme.clone(),
        host: host.clone(),
        port,
        path: path.clone(),
        url: url_str.to_string(),
        http_version: "HTTP/1.1".into(),
        request_size: body.len(),
        request_headers: req_headers.clone(),
        request_body: truncate_capture(&body),
        request_body_evicted: false,
        status: None,
        reason: None,
        response_headers: Vec::new(),
        response_body: Vec::new(),
        response_body_evicted: false,
        response_size: 0,
        content_type: None,
        timing: HttpTiming {
            started_at,
            ..Default::default()
        },
        error: None,
        matched_rules: Vec::new(),
        ws_frames: Vec::new(),
        llm: None,
        mcp: None,
        graphql: parse_graphql(req_ct.as_deref(), &body),
        jwts: extract_jwts(&req_headers),
        grpc_decoded: decode_grpc_or_protobuf(req_ct.as_deref(), &body),
        tags: vec![tag.to_string()],
    };
    analyze_flow(&mut flow);
    ctx.store.insert(flow);

    let boxed_body: ProxyBody =
        BodyExt::boxed(Full::new(Bytes::from(body)).map_err(|never| match never {}));

    match forward_upstream(
        ctx,
        &scheme,
        &host,
        port,
        method,
        &path,
        &req_headers,
        boxed_body,
        false,
    )
    .await
    {
        Ok((resp, connect_ms, tls_ms)) => {
            let ttfb_ms = started.elapsed().as_millis() as u64;
            let status = resp.status();
            let res_headers = header_map_to_vec(resp.headers());
            let (res_body, res_evicted) =
                match Limited::new(resp.into_body(), MAX_SINGLE_BODY_CAPTURE)
                    .collect()
                    .await
                {
                    Ok(c) => (c.to_bytes().to_vec(), false),
                    Err(_) => (Vec::new(), true),
                };
            let total_ms = started.elapsed().as_millis() as u64;
            let res_ct = Flow::get_header(&res_headers, "content-type").map(|s| s.to_string());

            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Completed;
                f.status = Some(status.as_u16());
                f.reason = status.canonical_reason().map(|s| s.to_string());
                f.response_headers = res_headers;
                f.response_size = res_body.len();
                f.response_body = truncate_capture(&res_body);
                f.response_body_evicted = res_evicted;
                f.content_type = res_ct;
                f.timing.connect_ms = Some(connect_ms);
                f.timing.tls_ms = tls_ms;
                f.timing.ttfb_ms = Some(ttfb_ms);
                f.timing.total_ms = Some(total_ms);
            });
            reanalyze_flow_lock_free(&ctx.store, flow_id);
            Ok(flow_id)
        }
        Err(e) => {
            let msg = format!("{e:#}");
            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Error;
                f.error = Some(msg.clone());
                f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
            });
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_upstream(
    ctx: &Arc<ProxyContext>,
    scheme: &str,
    host: &str,
    port: u16,
    method: Method,
    path: &str,
    headers: &[HeaderEntry],
    body: ProxyBody,
    prefer_h2c: bool,
) -> Result<(Response<Incoming>, u64, Option<u64>)> {
    // Optional corporate upstream proxy chaining
    if let Some(ref upstream_proxy) = ctx.upstream_proxy {
        return forward_via_upstream_proxy(
            ctx,
            upstream_proxy,
            scheme,
            host,
            port,
            method,
            path,
            headers,
            body,
        )
        .await;
    }

    let uri_str = build_url(scheme, host, port, path);
    let uri: Uri = uri_str
        .parse()
        .with_context(|| format!("invalid upstream URI: {uri_str}"))?;

    let conn_listed = collect_connection_headers(headers);
    let mut has_custom_host = false;
    let mut req_builder = Request::builder().method(method).uri(uri);
    for h in headers {
        let lower = h.name.to_ascii_lowercase();
        // Strip HTTP/1 hop-by-hop & HTTP/2 forbidden headers (preserving `te: trailers` for gRPC!)
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
        ) || conn_listed.iter().any(|c| c == &lower)
        {
            continue;
        }
        if lower == "te" && !h.value.trim().eq_ignore_ascii_case("trailers") {
            continue;
        }
        if lower == "host" {
            if prefer_h2c {
                continue;
            }
            has_custom_host = true;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }

    if !prefer_h2c && !has_custom_host {
        req_builder = req_builder.header("host", host_header_val(host, port, scheme));
    }

    let upstream_req = req_builder
        .body(body)
        .context("failed to build upstream HTTP request")?;

    let t0 = Instant::now();
    let resp = if prefer_h2c {
        ctx.h2c_client
            .request(upstream_req)
            .await
            .with_context(|| format!("HTTP/2 (h2c) request failed to {host}:{port}"))?
    } else {
        ctx.pooled_client
            .request(upstream_req)
            .await
            .with_context(|| format!("upstream request failed to {host}:{port}"))?
    };
    let _elapsed = t0.elapsed().as_millis() as u64;
    // Pooled clients reuse TCP/TLS connections, so connect/TLS handshake time is 0 on pool hits
    // and TTFB accurately reflects upstream wait time in the waterfall.
    Ok((resp, 0, None))
}

#[allow(clippy::too_many_arguments)]
async fn forward_via_upstream_proxy(
    ctx: &Arc<ProxyContext>,
    proxy_url: &str,
    scheme: &str,
    host: &str,
    port: u16,
    method: Method,
    path: &str,
    headers: &[HeaderEntry],
    body: ProxyBody,
) -> Result<(Response<Incoming>, u64, Option<u64>)> {
    let t_conn = Instant::now();
    let conn_listed = collect_connection_headers(headers);
    if scheme == "https" {
        let tcp = connect_via_upstream_proxy(proxy_url, host, port).await?;
        let connect_ms = t_conn.elapsed().as_millis() as u64;

        let t_tls = Instant::now();
        let mut h1_tls = (*ctx.upstream_tls).clone();
        h1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(h1_tls));
        let clean_host = strip_brackets(host);
        let server_name = ServerName::try_from(clean_host.to_string())
            .with_context(|| format!("invalid TLS SNI: {clean_host}"))?;
        let tls_stream = tokio::time::timeout(
            CONNECT_HANDSHAKE_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| anyhow::anyhow!("TLS handshake timeout to {clean_host}:{port}"))??;
        let tls_ms = t_tls.elapsed().as_millis() as u64;

        let mut has_host = false;
        let mut req_builder = Request::builder().method(method).uri(path);
        for h in headers {
            let lower = h.name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "proxy-connection"
                    | "proxy-authorization"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
            ) || conn_listed.iter().any(|c| c == &lower)
            {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(h.name.as_bytes()),
                HeaderValue::from_str(&h.value),
            ) {
                req_builder = req_builder.header(hn, hv);
            }
        }
        if !has_host {
            req_builder = req_builder.header("host", host_header_val(host, port, scheme));
        }
        let upstream_req = req_builder.body(body)?;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(upstream_req).await?;
        Ok((resp, connect_ms, Some(tls_ms)))
    } else {
        let parsed = url::Url::parse(proxy_url).context("invalid --upstream-proxy URL")?;
        let phost = strip_brackets(parsed.host_str().context("upstream proxy missing host")?);
        let pport = parsed.port_or_known_default().unwrap_or(8080);
        let tcp = tokio::time::timeout(
            CONNECT_HANDSHAKE_TIMEOUT,
            TcpStream::connect((phost, pport)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("timeout connecting to upstream proxy {phost}:{pport}"))??;
        let _ = tcp.set_nodelay(true);
        let connect_ms = t_conn.elapsed().as_millis() as u64;
        let full = build_url(scheme, host, port, path);
        let mut has_host = false;
        let mut req_builder = Request::builder().method(method).uri(full);
        if let Some(auth_val) = upstream_proxy_basic_auth(&parsed) {
            req_builder = req_builder.header("proxy-authorization", auth_val);
        }
        for h in headers {
            let lower = h.name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "proxy-connection"
                    | "proxy-authorization"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "connection"
                    | "upgrade"
            ) || conn_listed.iter().any(|c| c == &lower)
            {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(h.name.as_bytes()),
                HeaderValue::from_str(&h.value),
            ) {
                req_builder = req_builder.header(hn, hv);
            }
        }
        if !has_host {
            req_builder = req_builder.header("host", host_header_val(host, port, scheme));
        }
        let upstream_req = req_builder.body(body)?;
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(upstream_req).await?;
        Ok((resp, connect_ms, None))
    }
}

async fn connect_via_upstream_proxy(proxy_url: &str, host: &str, port: u16) -> Result<TcpStream> {
    let clean_host = strip_brackets(host);
    if !is_valid_connect_host(clean_host) {
        anyhow::bail!("refused invalid CONNECT target host: {clean_host}");
    }
    let parsed = url::Url::parse(proxy_url).context("invalid --upstream-proxy URL")?;
    let phost = strip_brackets(parsed.host_str().context("upstream proxy missing host")?);
    let pport = parsed.port_or_known_default().unwrap_or(8080);
    let mut tcp = tokio::time::timeout(
        CONNECT_HANDSHAKE_TIMEOUT,
        TcpStream::connect((phost, pport)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout connecting to upstream proxy {phost}:{pport}"))?
    .with_context(|| format!("failed to connect to upstream proxy {phost}:{pport}"))?;
    let _ = tcp.set_nodelay(true);

    let authority = format_host_port(clean_host, port);
    let mut connect_req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth_val) = upstream_proxy_basic_auth(&parsed) {
        connect_req.push_str(&format!("Proxy-Authorization: {auth_val}\r\n"));
    }
    connect_req.push_str("\r\n");
    tokio::time::timeout(
        CONNECT_HANDSHAKE_TIMEOUT,
        tcp.write_all(connect_req.as_bytes()),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout writing CONNECT to upstream proxy"))??;

    let mut resp_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let mut found_end = false;
    tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, async {
        while resp_buf.len() < 8192 {
            tcp.read_exact(&mut byte).await?;
            resp_buf.push(byte[0]);
            if resp_buf.ends_with(b"\r\n\r\n") {
                found_end = true;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("timeout reading CONNECT response from upstream proxy"))??;

    if !found_end {
        anyhow::bail!("upstream proxy CONNECT response headers exceeded 8 KB limit");
    }
    let header_str = String::from_utf8_lossy(&resp_buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200")
        && (status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 "));
    if !ok {
        anyhow::bail!("upstream proxy rejected CONNECT {authority}: {status_line}");
    }
    Ok(tcp)
}

/// Full WebSocket MITM interception (both ws:// and wss://) with real-time frame capture.
async fn handle_websocket(
    req: Request<Incoming>,
    ctx: Arc<ProxyContext>,
    scheme: &str,
    default_host: String,
    default_port: u16,
    from_connect: bool,
) -> Response<ProxyBody> {
    let started = Instant::now();
    let started_at = Utc::now();
    let (host, port) = if from_connect {
        (default_host, default_port)
    } else {
        extract_host_port(req.uri(), req.headers(), scheme).unwrap_or((default_host, default_port))
    };
    if is_proxy_self_target(&host, port, &ctx.proxy_addr) {
        return plain_response(
            StatusCode::LOOP_DETECTED,
            "text/plain",
            "Vitro refused recursive WebSocket loop to its own listener.\n",
        );
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
    let ws_url = build_url(ws_scheme, &host, port, &path);

    let ws_key = match req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
    {
        Some(k) => k.to_string(),
        None => {
            return plain_response(
                StatusCode::BAD_REQUEST,
                "text/plain",
                "Missing Sec-WebSocket-Key",
            );
        }
    };
    let req_headers = header_map_to_vec(req.headers());

    let flow_id = ctx.store.next_flow_id();
    let flow = Flow {
        id: flow_id,
        kind: FlowKind::WebSocket,
        state: FlowState::Active,
        method: "GET".into(),
        scheme: ws_scheme.into(),
        host: host.clone(),
        port,
        path: path.clone(),
        url: ws_url.clone(),
        http_version: "HTTP/1.1".into(),
        request_headers: req_headers.clone(),
        request_body: Vec::new(),
        request_body_evicted: false,
        request_size: 0,
        status: Some(101),
        reason: Some("Switching Protocols".into()),
        response_headers: Vec::new(),
        response_body: Vec::new(),
        response_body_evicted: false,
        response_size: 0,
        content_type: Some("websocket".into()),
        timing: HttpTiming {
            started_at,
            ..Default::default()
        },
        error: None,
        matched_rules: Vec::new(),
        ws_frames: Vec::new(),
        llm: None,
        mcp: None,
        graphql: None,
        jwts: extract_jwts(&req_headers),
        grpc_decoded: None,
        tags: vec!["ws".into()],
    };
    ctx.store.insert(flow);

    let mut ws_req_builder = http::Request::builder().uri(&ws_url);
    for h in &req_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
                | "host"
        ) {
            continue;
        }
        ws_req_builder = ws_req_builder.header(h.name.as_str(), h.value.as_str());
    }
    let upstream_req = match ws_req_builder
        .header("host", host_header_val(&host, port, scheme))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", &ws_key)
        .body(())
    {
        Ok(r) => r,
        Err(e) => {
            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Error;
                f.error = Some(e.to_string());
            });
            return plain_response(StatusCode::BAD_GATEWAY, "text/plain", &e.to_string());
        }
    };

    let tcp_res = match ctx.upstream_proxy {
        Some(ref up) => connect_via_upstream_proxy(up, &host, port).await,
        None => tokio::time::timeout(
            CONNECT_HANDSHAKE_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("WebSocket connect timeout to {host}:{port}"))
        .and_then(|r| r.map_err(anyhow::Error::from)),
    };
    let tcp = match tcp_res {
        Ok(s) => s,
        Err(e) => {
            ctx.store.update(flow_id, |f| {
                f.state = FlowState::Error;
                f.error = Some(e.to_string());
            });
            return plain_response(StatusCode::BAD_GATEWAY, "text/plain", &e.to_string());
        }
    };
    let _ = tcp.set_nodelay(true);

    let accept_key = compute_ws_accept(&ws_key);
    let mut resp_builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-accept", accept_key);

    if ws_scheme == "wss" {
        let mut ws_tls = (*ctx.upstream_tls).clone();
        ws_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(ws_tls));
        let (upstream_ws, up_resp) = match tokio_tungstenite::client_async_tls_with_config(
            upstream_req,
            tcp,
            None,
            Some(connector),
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                ctx.store.update(flow_id, |f| {
                    f.state = FlowState::Error;
                    f.error = Some(e.to_string());
                });
                return plain_response(StatusCode::BAD_GATEWAY, "text/plain", &e.to_string());
            }
        };
        if let Some(proto) = up_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
        {
            resp_builder = resp_builder.header("sec-websocket-protocol", proto);
        }
        let store = Arc::clone(&ctx.store);
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let client_ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        None,
                    )
                    .await;
                    proxy_ws_streams(flow_id, store, client_ws, upstream_ws, started).await;
                }
                Err(e) => {
                    store.update(flow_id, |f| {
                        f.state = FlowState::Error;
                        f.error = Some(format!("WebSocket upgrade failed: {e}"));
                    });
                }
            }
        });
    } else {
        let (upstream_ws, up_resp) = match tokio_tungstenite::client_async(upstream_req, tcp).await
        {
            Ok(pair) => pair,
            Err(e) => {
                ctx.store.update(flow_id, |f| {
                    f.state = FlowState::Error;
                    f.error = Some(e.to_string());
                });
                return plain_response(StatusCode::BAD_GATEWAY, "text/plain", &e.to_string());
            }
        };
        if let Some(proto) = up_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
        {
            resp_builder = resp_builder.header("sec-websocket-protocol", proto);
        }
        let store = Arc::clone(&ctx.store);
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let client_ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        None,
                    )
                    .await;
                    proxy_ws_streams(flow_id, store, client_ws, upstream_ws, started).await;
                }
                Err(e) => {
                    store.update(flow_id, |f| {
                        f.state = FlowState::Error;
                        f.error = Some(format!("WebSocket upgrade failed: {e}"));
                    });
                }
            }
        });
    }

    resp_builder
        .body(BodyExt::boxed(
            Full::new(Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

async fn proxy_ws_streams<C, S>(
    flow_id: u64,
    store: Arc<FlowStore>,
    client_ws: WebSocketStream<C>,
    server_ws: WebSocketStream<S>,
    started: Instant,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_sink, mut c_stream) = client_ws.split();
    let (mut s_sink, mut s_stream) = server_ws.split();

    let store_c2s = Arc::clone(&store);
    let c2s = async move {
        while let Some(Ok(msg)) = c_stream.next().await {
            record_ws_msg(flow_id, &store_c2s, WsDirection::ClientToServer, &msg);
            let is_close = matches!(msg, WsMessage::Close(_));
            if s_sink.send(msg).await.is_err() || is_close {
                break;
            }
        }
    };

    let store_s2c = Arc::clone(&store);
    let s2c = async move {
        while let Some(Ok(msg)) = s_stream.next().await {
            record_ws_msg(flow_id, &store_s2c, WsDirection::ServerToClient, &msg);
            let is_close = matches!(msg, WsMessage::Close(_));
            if c_sink.send(msg).await.is_err() || is_close {
                break;
            }
        }
    };

    tokio::select! {
        _ = c2s => {}
        _ = s2c => {}
    }

    store.update(flow_id, |f| {
        f.state = FlowState::Completed;
        f.timing.total_ms = Some(started.elapsed().as_millis() as u64);
    });
}

fn record_ws_msg(flow_id: u64, store: &FlowStore, direction: WsDirection, msg: &WsMessage) {
    let (opcode, size, text, b64) = match msg {
        WsMessage::Text(t) => {
            let truncated = if t.len() <= MAX_WS_FRAME_CAPTURE {
                t.to_string()
            } else {
                let mut end = MAX_WS_FRAME_CAPTURE;
                while end > 0 && !t.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}... [truncated {} bytes]", &t[..end], t.len() - end)
            };
            ("text", t.len(), Some(truncated), None)
        }
        WsMessage::Binary(b) => {
            let cap = b.len().min(MAX_WS_FRAME_CAPTURE);
            (
                "binary",
                b.len(),
                None,
                Some(base64::engine::general_purpose::STANDARD.encode(&b[..cap])),
            )
        }
        WsMessage::Ping(b) => ("ping", b.len(), None, None),
        WsMessage::Pong(b) => ("pong", b.len(), None, None),
        WsMessage::Close(cf) => (
            "close",
            0,
            cf.as_ref().map(|c| format!("{} {}", c.code, c.reason)),
            None,
        ),
        WsMessage::Frame(_) => return,
    };

    let frame = WsFrame {
        id: store.next_ws_frame_id(),
        timestamp: Utc::now(),
        direction,
        opcode: opcode.to_string(),
        size,
        payload_text: text,
        payload_base64: b64,
    };
    store.add_ws_frame(flow_id, frame);
}

fn compute_ws_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

// --- Onboarding portal (`http://vitro.local`) ---

fn is_onboarding_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "vitro.local" | "vitro.ca" | "ca.vitro"
    )
}

fn serve_onboarding(uri: &Uri, ctx: &ProxyContext) -> Response<ProxyBody> {
    let path = uri.path();
    if path == "/ca.pem" || path == "/ca.crt" {
        return bytes_response(
            StatusCode::OK,
            vec![
                ("content-type".into(), "application/x-x509-ca-cert".into()),
                (
                    "content-disposition".into(),
                    "attachment; filename=\"vitro-ca.crt\"".into(),
                ),
            ],
            ctx.ca.ca_cert_pem().as_bytes().to_vec(),
        );
    }
    if path == "/ca.der" {
        return bytes_response(
            StatusCode::OK,
            vec![
                ("content-type".into(), "application/x-x509-ca-cert".into()),
                (
                    "content-disposition".into(),
                    "attachment; filename=\"vitro-ca.cer\"".into(),
                ),
            ],
            ctx.ca.ca_cert_der().to_vec(),
        );
    }

    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vitro — Local CA Certificate</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;max-width:560px;margin:48px auto;padding:0 20px;color:#111;background:#fafafa;line-height:1.55}}
a.btn{{display:inline-block;padding:10px 18px;background:#111;color:#fff;text-decoration:none;border-radius:6px;margin:8px 8px 8px 0;font-weight:500}}
code{{background:#eaeaea;padding:2px 6px;border-radius:4px;font-size:0.9em}}</style></head>
<body><h1>Vitro Debugging Proxy</h1>
<p>You are connected through Vitro (<code>{}</code>). Download and trust the local CA certificate on this device to inspect HTTPS traffic:</p>
<p><a class="btn" href="/ca.crt">Download CA (.crt / PEM)</a><a class="btn" href="/ca.der">Download CA (.cer / DER)</a></p>
<p><strong>iOS:</strong> Install profile in Settings &rarr; Profile Downloaded &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; Enable Vitro CA.</p>
<p><strong>Android:</strong> Settings &rarr; Security &rarr; Encryption &amp; Credentials &rarr; Install a certificate &rarr; CA certificate.</p>
<p>Web Workbench UI: <a href="http://{}">http://{}</a></p></body></html>"#,
        ctx.proxy_addr, ctx.ui_addr, ctx.ui_addr
    );
    plain_response(StatusCode::OK, "text/html; charset=utf-8", &html)
}

// --- Helpers ---

fn finalize_synthetic_flow(
    store: &FlowStore,
    flow_id: u64,
    state: FlowState,
    status: StatusCode,
    headers: &[(String, String)],
    body: &[u8],
    started: Instant,
) {
    let hdr_entries: Vec<HeaderEntry> = headers
        .iter()
        .map(|(k, v)| HeaderEntry {
            name: k.clone(),
            value: v.clone(),
        })
        .collect();
    let ct = Flow::get_header(&hdr_entries, "content-type").map(|s| s.to_string());
    let total_ms = started.elapsed().as_millis() as u64;
    let captured = truncate_capture(body);
    let size = body.len();
    store.update(flow_id, |f| {
        f.state = state;
        f.status = Some(status.as_u16());
        f.reason = status.canonical_reason().map(|s| s.to_string());
        f.response_headers = hdr_entries;
        f.response_body = captured;
        f.response_size = size;
        f.content_type = ct;
        f.timing.ttfb_ms = Some(total_ms);
        f.timing.total_ms = Some(total_ms);
        analyze_flow(f);
    });
}

fn method_from_store(store: &FlowStore, flow_id: u64) -> String {
    store
        .get(flow_id)
        .map(|f| f.method)
        .unwrap_or_else(|| "GET".into())
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

fn format_http_version(v: Version) -> String {
    match v {
        Version::HTTP_09 => "HTTP/0.9".into(),
        Version::HTTP_10 => "HTTP/1.0".into(),
        Version::HTTP_11 => "HTTP/1.1".into(),
        Version::HTTP_2 => "HTTP/2".into(),
        Version::HTTP_3 => "HTTP/3".into(),
        _ => "HTTP/1.1".into(),
    }
}

fn strip_brackets(host: &str) -> &str {
    let t = host.trim();
    t.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t)
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_brackets(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn is_valid_connect_host(host: &str) -> bool {
    let clean = strip_brackets(host);
    if clean.is_empty() || clean.len() > 255 {
        return false;
    }
    if clean.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn is_proxy_self_target(host: &str, port: u16, proxy_addr: &str) -> bool {
    let Ok(proxy_sock) = proxy_addr.parse::<SocketAddr>() else {
        return false;
    };
    if port != proxy_sock.port() {
        return false;
    }
    let clean = strip_brackets(host);
    let proxy_ip = proxy_sock.ip();
    if clean.eq_ignore_ascii_case("localhost") || clean == "127.0.0.1" || clean == "::1" {
        return proxy_ip.is_loopback() || proxy_ip.is_unspecified();
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return ip == proxy_ip || (ip.is_loopback() && proxy_ip.is_unspecified());
    }
    false
}

fn upstream_proxy_basic_auth(parsed: &url::Url) -> Option<String> {
    if parsed.username().is_empty() && parsed.password().is_none() {
        return None;
    }
    let user = percent_decode_str(parsed.username()).decode_utf8_lossy();
    let pass = percent_decode_str(parsed.password().unwrap_or_default()).decode_utf8_lossy();
    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {b64}"))
}

fn collect_connection_headers(headers: &[HeaderEntry]) -> Vec<String> {
    let mut out = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection") {
            for token in h.value.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// Run LLM/MCP decompression and analysis outside `FlowStore`'s write lock so
/// concurrent proxied requests and UI readers are never stalled.
fn reanalyze_flow_lock_free(store: &FlowStore, flow_id: u64) {
    let Some(mut snapshot) = store.get(flow_id) else {
        return;
    };
    analyze_flow(&mut snapshot);
    let llm = snapshot.llm;
    let mcp = snapshot.mcp;
    let kind = snapshot.kind;
    let tags = snapshot.tags;
    store.update(flow_id, |f| {
        f.llm = llm;
        f.mcp = mcp;
        f.kind = kind;
        f.tags = tags;
    });
}

fn extract_host_port(uri: &Uri, headers: &HeaderMap, scheme: &str) -> Option<(String, u16)> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    if let Some(auth) = uri.authority() {
        return Some((
            strip_brackets(auth.host()).to_string(),
            auth.port_u16().unwrap_or(default_port),
        ));
    }
    let host_hdr = headers.get("host")?.to_str().ok()?;
    Some(split_host_port(host_hdr, default_port))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let s = authority.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
    }
    (strip_brackets(s).to_string(), default_port)
}

fn host_header_val(host: &str, port: u16, scheme: &str) -> String {
    let clean = strip_brackets(host);
    let formatted_host = if clean.contains(':') {
        format!("[{clean}]")
    } else {
        clean.to_string()
    };
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn build_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    let clean = strip_brackets(host);
    let formatted_host = if clean.contains(':') {
        format!("[{clean}]")
    } else {
        clean.to_string()
    };
    let is_default = (scheme == "http" && port == 80)
        || (scheme == "https" && port == 443)
        || (scheme == "ws" && port == 80)
        || (scheme == "wss" && port == 443);
    if is_default {
        format!("{scheme}://{formatted_host}{path}")
    } else {
        format!("{scheme}://{formatted_host}:{port}{path}")
    }
}

fn header_map_to_vec(headers: &HeaderMap) -> Vec<HeaderEntry> {
    headers
        .iter()
        .map(|(k, v)| HeaderEntry {
            name: k.as_str().to_string(),
            value: String::from_utf8_lossy(v.as_bytes()).to_string(),
        })
        .collect()
}

fn set_header_vec(headers: &mut Vec<HeaderEntry>, name: &str, value: &str) {
    headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
    headers.push(HeaderEntry {
        name: name.to_string(),
        value: value.to_string(),
    });
}

fn strip_hop_by_hop(headers: &mut Vec<HeaderEntry>) {
    let conn_listed = collect_connection_headers(headers);
    headers.retain(|h| {
        let lower = h.name.to_ascii_lowercase();
        !matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
        ) && !conn_listed.iter().any(|c| c == &lower)
    });
}

fn truncate_capture(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() <= MAX_SINGLE_BODY_CAPTURE {
        bytes.to_vec()
    } else {
        bytes[..MAX_SINGLE_BODY_CAPTURE].to_vec()
    }
}

fn build_hyper_response(
    status: StatusCode,
    headers: &[HeaderEntry],
    body: ProxyBody,
) -> Response<ProxyBody> {
    let mut builder = Response::builder().status(status);
    for h in headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(body)
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn plain_response(status: StatusCode, content_type: &str, text: &str) -> Response<ProxyBody> {
    bytes_response(
        status,
        vec![("content-type".into(), content_type.into())],
        text.as_bytes().to_vec(),
    )
}

fn bytes_response(
    status: StatusCode,
    headers: Vec<(String, String)>,
    bytes: Vec<u8>,
) -> Response<ProxyBody> {
    let mut builder = Response::builder().status(status);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    builder = builder.header("content-length", bytes.len().to_string());
    builder
        .body(BodyExt::boxed(
            Full::new(Bytes::from(bytes)).map_err(|never| match never {}),
        ))
        .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(BodyExt::boxed(
            Full::new(Bytes::new()).map_err(|never| match never {}),
        ))
        .unwrap()
}

fn pseudo_random_u64(seed: u64) -> u64 {
    let nanos = Utc::now().timestamp_subsec_nanos() as u64;
    let mut x = seed ^ nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// AsyncRead/AsyncWrite adapter that replays one peeked byte before reading the inner stream.
struct PrefixedStream<T> {
    prefix: Option<u8>,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedStream<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(b) = self.prefix.take() {
            if buf.remaining() > 0 {
                buf.put_slice(&[b]);
                return std::task::Poll::Ready(Ok(()));
            }
            self.prefix = Some(b);
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn bind_proxy(addr: &str) -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind Vitro proxy on {addr}"))?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}
