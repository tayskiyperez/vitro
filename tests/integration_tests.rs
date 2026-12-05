use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use vitro::decoders::{decode_grpc_or_protobuf, extract_jwts, parse_graphql};
use vitro::model::{FlowKind, FlowState, HeaderEntry};
use vitro::store::{FlowStore, STREAMING_PREVIEW_CAPTURE};
use vitro::{start_vitro, VitroConfig};

async fn spawn_vitro_test() -> (vitro::RunningVitro, tempfile_dir::TempDir) {
    spawn_vitro_with_cfg(|_| {}).await
}

async fn spawn_vitro_with_cfg(
    configure: impl FnOnce(&mut VitroConfig),
) -> (vitro::RunningVitro, tempfile_dir::TempDir) {
    let dir = tempfile_dir::TempDir::new();
    let mut cfg = VitroConfig {
        proxy_addr: "127.0.0.1:0".into(),
        ui_addr: "127.0.0.1:0".into(),
        ca_dir: dir.path().to_path_buf(),
        rules_file: None,
        passthrough_hosts: vec![],
        upstream_proxy: None,
        max_flows: 500,
        max_body_mb: 8,
        insecure_upstream: true,
        allow_api_map_local: false,
    };
    configure(&mut cfg);
    let running = start_vitro(cfg).await.expect("start_vitro failed");
    (running, dir)
}

fn authed_api_client(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "x-vitro-token",
        reqwest::header::HeaderValue::from_str(token).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// Minimal zero-dependency temp directory helper for integration tests.
mod tempfile_dir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("vitro-test-{}-{id}", std::process::id()));
            let _ = std::fs::create_dir_all(&p);
            Self(p)
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Spawn a versatile local HTTP upstream test server covering JSON, gzip, huge 5 MB payload,
/// SSE LLM, MCP, and echo.
async fn spawn_mock_upstream() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();

                    let resp = match path.as_str() {
                        "/gzip" => {
                            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                            enc.write_all(br#"{"compressed":true,"hello":"vitro"}"#)
                                .unwrap();
                            let gz = enc.finish().unwrap();
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .header("content-encoding", "gzip")
                                .body(Full::new(Bytes::from(gz)))
                                .unwrap()
                        }
                        "/large" => {
                            let big = vec![b'A'; 5 * 1024 * 1024]; // 5 MB (> 4 MB capture cap)
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/octet-stream")
                                .header("content-length", big.len().to_string())
                                .body(Full::new(Bytes::from(big)))
                                .unwrap()
                        }
                        "/echo" => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(body))
                            .unwrap(),
                        "/v1/chat/completions" => {
                            let sse = concat!(
                                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello \"}}]}\n\n",
                                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world!\"}}]}\n\n",
                                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n",
                                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Tokyo\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":45}}\n\n",
                                "data: [DONE]\n\n"
                            );
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(sse)))
                                .unwrap()
                        }
                        "/v1/messages" => {
                            let sse = concat!(
                                "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":300}}}\n\n",
                                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Let me verify...\"}}\n\n",
                                "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"All checks pass.\"}}\n\n",
                                "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":25}}\n\n"
                            );
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(sse)))
                                .unwrap()
                        }
                        "/mcp" => {
                            let reply = json!({
                                "jsonrpc": "2.0",
                                "id": 7,
                                "result": { "content": [{"type": "text", "text": "README.md"}] }
                            });
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&reply).unwrap())))
                                .unwrap()
                        }
                        _ => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(io, svc)
                .await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn test_http_gzip_llm_sse_and_mcp_detection() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let upstream = spawn_mock_upstream().await;

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();

    let r = client
        .get(format!("http://{upstream}/gzip"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(!r.bytes().await.unwrap().is_empty());

    let llm_resp = client
        .post(format!("http://{upstream}/v1/chat/completions"))
        .json(&json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [
                {"role": "system", "content": "You are helpful."},
                {"role": "user", "content": "Check weather in Tokyo"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(llm_resp.status(), 200);
    assert!(llm_resp.text().await.unwrap().contains("[DONE]"));

    let anth_resp = client
        .post(format!("http://{upstream}/v1/messages"))
        .json(&json!({
            "model": "claude-sonnet-4-20250514",
            "stream": true,
            "system": "Be concise",
            "messages": [{"role": "user", "content": "Status?"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(anth_resp.status(), 200);
    let _ = anth_resp.text().await.unwrap();

    let mcp_resp = client
        .post(format!("http://{upstream}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "list_dir", "arguments": {"path": "."}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), 200);
    let _ = mcp_resp.text().await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let api = authed_api_client(&vitro.api_token);
    let flows: Vec<Value> = api
        .get(format!("http://{}/api/flows", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(flows.len(), 4);

    let gzip_id = flows.iter().find(|f| f["path"] == "/gzip").unwrap()["id"]
        .as_u64()
        .unwrap();
    let gzip_detail: Value = api
        .get(format!("http://{}/api/flows/{gzip_id}", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(gzip_detail["response_body_text"]
        .as_str()
        .unwrap()
        .contains("\"compressed\":true"));

    let openai_id = flows
        .iter()
        .find(|f| f["path"] == "/v1/chat/completions")
        .unwrap()["id"]
        .as_u64()
        .unwrap();
    let openai_detail: Value = api
        .get(format!("http://{}/api/flows/{openai_id}", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(openai_detail["kind"], "llm");
    assert_eq!(openai_detail["llm"]["assistant_text"], "Hello world!");
    assert_eq!(openai_detail["llm"]["tool_calls"][0]["name"], "get_weather");
    assert_eq!(
        openai_detail["llm"]["tool_calls"][0]["arguments"],
        "{\"city\":\"Tokyo\"}"
    );
    assert_eq!(openai_detail["llm"]["input_tokens"], 120);
    assert_eq!(openai_detail["llm"]["output_tokens"], 45);
    assert!(openai_detail["llm"]["estimated_cost_usd"].as_f64().unwrap() > 0.0);

    let anth_id = flows.iter().find(|f| f["path"] == "/v1/messages").unwrap()["id"]
        .as_u64()
        .unwrap();
    let anth_detail: Value = api
        .get(format!("http://{}/api/flows/{anth_id}", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anth_detail["llm"]["thinking_text"], "Let me verify...");
    assert_eq!(anth_detail["llm"]["assistant_text"], "All checks pass.");
    assert_eq!(anth_detail["llm"]["cache_read_tokens"], 300);

    let mcp_id = flows.iter().find(|f| f["path"] == "/mcp").unwrap()["id"]
        .as_u64()
        .unwrap();
    let mcp_detail: Value = api
        .get(format!("http://{}/api/flows/{mcp_id}", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_detail["kind"], "mcp");
    assert_eq!(mcp_detail["mcp"]["method"], "tools/call");

    let summary: Value = api
        .get(format!("http://{}/api/llm/summary", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["total_requests"], 2);
    assert!(summary["estimated_cost_usd"].as_f64().unwrap() > 0.0);

    vitro.abort();
}

#[tokio::test]
async fn test_https_connect_mitm_with_local_ca() {
    let (vitro, _tmp) = spawn_vitro_test().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let server_cfg = vitro.ctx.ca.server_config_for_host("127.0.0.1").unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(tls) = acceptor.accept(stream).await {
                let io = TokioIo::new(tls);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(br#"{"tls":"mitm_ok"}"#)))
                            .unwrap(),
                    )
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(io, svc)
                .await;
            }
        }
    });

    let ca_cert = reqwest::Certificate::from_pem(vitro.ctx.ca.ca_cert_pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();

    let resp = client
        .get(format!("https://{tls_addr}/secret-endpoint"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), r#"{"tls":"mitm_ok"}"#);

    let flows = vitro.ctx.store.list_summaries(None, 10, 0);
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].kind, FlowKind::Https);
    assert_eq!(flows[0].path, "/secret-endpoint");
    assert_eq!(flows[0].status, Some(200));

    vitro.abort();
}

#[tokio::test]
async fn test_rules_mock_modify_block_and_breakpoint_edit() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let upstream = spawn_mock_upstream().await;
    let api = authed_api_client(&vitro.api_token);
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();

    // 1. Add Mock rule
    let r = api
        .post(format!("http://{}/api/rules", vitro.ui_addr))
        .json(&json!({
            "name": "mock-flags",
            "enabled": true,
            "match": { "path_prefix": "/api/flags" },
            "action": {
                "type": "mock",
                "status": 201,
                "headers": { "content-type": "application/json" },
                "body": "{\"mocked\":true}"
            }
        }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    let mocked = proxied
        .get(format!("http://{upstream}/api/flags"))
        .send()
        .await
        .unwrap();
    assert_eq!(mocked.status(), 201);
    assert_eq!(mocked.text().await.unwrap(), r#"{"mocked":true}"#);

    // 2. Add Modify (CORS + gzip body replace) rule
    api.post(format!("http://{}/api/rules", vitro.ui_addr))
        .json(&json!({
            "name": "rewrite-gzip",
            "enabled": true,
            "match": { "path_prefix": "/gzip" },
            "action": {
                "type": "modify",
                "set_response_headers": { "x-rewritten": "yes" },
                "replace_response_body": { "find": "vitro", "replace": "patched" }
            }
        }))
        .send()
        .await
        .unwrap();

    let gz_mod = proxied
        .get(format!("http://{upstream}/gzip"))
        .send()
        .await
        .unwrap();
    assert_eq!(gz_mod.headers().get("x-rewritten").unwrap(), "yes");
    assert!(gz_mod.headers().get("content-encoding").is_none());
    let gz_txt = gz_mod.text().await.unwrap();
    assert!(gz_txt.contains("\"hello\":\"patched\""));

    // 3. Interactive Breakpoint live edit
    api.post(format!("http://{}/api/rules", vitro.ui_addr))
        .json(&json!({
            "name": "bp-echo",
            "enabled": true,
            "match": { "path_prefix": "/echo", "method": "POST" },
            "action": { "type": "breakpoint", "phase": "request" }
        }))
        .send()
        .await
        .unwrap();

    let req_task = tokio::spawn({
        let proxied = proxied.clone();
        async move {
            proxied
                .post(format!("http://{upstream}/echo"))
                .body("{\"original\":true}")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        }
    });

    let mut bp_id = None;
    for _ in 0..40 {
        let bps: Vec<Value> = api
            .get(format!("http://{}/api/breakpoints", vitro.ui_addr))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(first) = bps.first() {
            bp_id = first["id"].as_u64();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let bp_id = bp_id.expect("expected request to hit breakpoint");

    let res = api
        .post(format!(
            "http://{}/api/breakpoints/{bp_id}/resolve",
            vitro.ui_addr
        ))
        .json(&json!({
            "action": "resume",
            "body": "{\"edited_live\":true}"
        }))
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());

    let final_echo = req_task.await.unwrap();
    assert_eq!(final_echo, "{\"edited_live\":true}");

    vitro.abort();
}

#[tokio::test]
async fn test_control_api_security_boundaries() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let raw = reqwest::Client::new();

    // 1. /healthz works without token and does not emit wildcard CORS
    let health = raw
        .get(format!("http://{}/healthz", vitro.ui_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert!(health
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // 2. Missing X-Vitro-Token returns 401
    let unauth = raw
        .get(format!("http://{}/api/flows", vitro.ui_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // 3. Invalid X-Vitro-Token returns 401
    let wrong = raw
        .get(format!("http://{}/api/flows", vitro.ui_addr))
        .header("x-vitro-token", "00000000000000000000000000000000")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);

    // 4. DNS rebinding Host header is rejected with 403
    let rebind = raw
        .get(format!("http://{}/api/stats", vitro.ui_addr))
        .header("host", "attacker.example.com")
        .header("x-vitro-token", &vitro.api_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rebind.status(), 403);

    // 5. Cross-origin Origin header is rejected with 403
    let cross_origin = raw
        .get(format!("http://{}/api/stats", vitro.ui_addr))
        .header("origin", "https://evil.example")
        .header("x-vitro-token", &vitro.api_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), 403);

    // 6. map_local rule creation over HTTP API is denied by default (prevents local file read)
    let api = authed_api_client(&vitro.api_token);
    let ml = api
        .post(format!("http://{}/api/rules", vitro.ui_addr))
        .json(&json!({
            "name": "steal-file",
            "enabled": true,
            "match": { "path_prefix": "/secret" },
            "action": { "type": "map_local", "file_path": "/etc/passwd" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ml.status(), 403);

    // 7. Embedded HTML shell injects the session token and sets security headers (including CSP)
    let ui_resp = raw
        .get(format!("http://{}/", vitro.ui_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), 200);
    assert_eq!(ui_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(ui_resp.headers().get("content-security-policy").is_some());
    let html = ui_resp.text().await.unwrap();
    assert!(html.contains(&vitro.api_token));
    assert!(!html.contains("__VITRO_SESSION_TOKEN__"));

    // 8. Query `?token=` is NOT accepted on mutating POST/DELETE routes
    let q_mut = raw
        .delete(format!(
            "http://{}/api/flows?token={}",
            vitro.ui_addr, vitro.api_token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(q_mut.status(), 401);

    // 9. Malformed IPv6 Host header `[::1]evil.com` is rejected with 403
    let bad_v6 = raw
        .get(format!("http://{}/api/stats", vitro.ui_addr))
        .header("host", "[::1]evil.com")
        .header("x-vitro-token", &vitro.api_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_v6.status(), 403);

    // 10. Toggling a disabled disk-loaded `map_local` rule via API is rejected with 403
    vitro
        .ctx
        .rules
        .import_yaml_trusted(
            "rules:\n  - name: disk-ml\n    enabled: false\n    match:\n      host: example.com\n    action:\n      type: map_local\n      file_path: ./Cargo.toml\n",
        )
        .unwrap();
    let ml_toggle = api
        .post(format!("http://{}/api/rules/disk-ml/toggle", vitro.ui_addr))
        .json(&json!({"enabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(ml_toggle.status(), 403);

    // 11. Recursive proxy loop targeting Vitro's own proxy listener returns 508 Loop Detected
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();
    let loop_resp = proxied
        .get(format!("http://{}/loop-test", vitro.proxy_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(loop_resp.status(), 508);

    vitro.abort();
}

#[tokio::test]
async fn test_large_body_streaming_passthrough_and_diff() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let upstream = spawn_mock_upstream().await;
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();

    // Stream a 5 MB response (> 4 MB capture threshold) without truncation to client
    let big_resp = proxied
        .get(format!("http://{upstream}/large"))
        .send()
        .await
        .unwrap();
    assert_eq!(big_resp.status(), 200);
    let body = big_resp.bytes().await.unwrap();
    assert_eq!(body.len(), 5 * 1024 * 1024);

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let flow = vitro.ctx.store.all_flows().into_iter().next().unwrap();
    assert_eq!(flow.response_size, 5 * 1024 * 1024);
    assert!(flow.response_body.len() <= STREAMING_PREVIEW_CAPTURE);
    assert!(flow.response_body_evicted);

    // Two JSON flows to test `/api/diff`
    let api = authed_api_client(&vitro.api_token);
    let a: Value = api
        .post(format!("http://{}/api/compose", vitro.ui_addr))
        .json(&json!({
            "method": "POST",
            "url": format!("http://{upstream}/echo"),
            "headers": [{"name": "x-ver", "value": "1"}],
            "body": "{\"version\":1,\"flag\":false}"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let b: Value = api
        .post(format!("http://{}/api/compose", vitro.ui_addr))
        .json(&json!({
            "method": "POST",
            "url": format!("http://{upstream}/echo"),
            "headers": [{"name": "x-ver", "value": "2"}],
            "body": "{\"version\":2,\"flag\":true}"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let diff: Value = api
        .get(format!(
            "http://{}/api/diff?a={}&b={}",
            vitro.ui_addr, a["id"], b["id"]
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let req_diffs = diff["request_headers_diff"].as_array().unwrap();
    let x_ver = req_diffs.iter().find(|h| h["name"] == "x-ver").unwrap();
    assert_eq!(x_ver["kind"], "changed");
    let lines = diff["response_body_diff"].as_array().unwrap();
    assert!(lines.iter().any(|l| l["op"] == "add"));
    assert!(lines.iter().any(|l| l["op"] == "del"));

    vitro.abort();
}

#[tokio::test]
async fn test_http2_grpc_trailers_and_upstream_proxy_chaining() {
    // 1. Spawn an HTTP/2 (h2c) gRPC mock upstream returning payload + HTTP/2 trailers
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((stream, _)) = grpc_listener.accept().await {
            let io = TokioIo::new(stream);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                let proto = vec![0x0a, 0x04, b'g', b'r', b'p', b'c'];
                let mut frame = vec![0u8];
                frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
                frame.extend_from_slice(&proto);

                let mut tr = HeaderMap::new();
                tr.insert("grpc-status", HeaderValue::from_static("0"));
                tr.insert("grpc-message", HeaderValue::from_static("ok"));

                let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> =
                    vec![Ok(Frame::data(Bytes::from(frame))), Ok(Frame::trailers(tr))];
                let body = StreamBody::new(futures_util::stream::iter(frames));
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/grpc")
                        .body(body)
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let (vitro, _tmp) = spawn_vitro_test().await;

    // Send an HTTP/2 h2c gRPC request directly through Vitro proxy
    let tcp = tokio::net::TcpStream::connect(vitro.proxy_addr)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let grpc_req = Request::builder()
        .method("POST")
        .uri(format!("http://{grpc_addr}/demo.Greeter/SayHello"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01])))
        .unwrap();

    let resp = sender.send_request(grpc_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().expect("expected gRPC HTTP/2 trailers");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let flows = vitro.ctx.store.all_flows();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].kind, FlowKind::Grpc);
    assert!(flows[0]
        .response_headers
        .iter()
        .any(|h| h.name == "trailer:grpc-status" && h.value == "0"));

    // 2. Test `--upstream-proxy` chaining: downstream Vitro -> upstream Vitro -> mock server
    let upstream = spawn_mock_upstream().await;
    let (chain_vitro, _tmp2) = spawn_vitro_with_cfg(|c| {
        c.upstream_proxy = Some(format!("http://{}", vitro.proxy_addr));
    })
    .await;

    let chained_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", chain_vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();
    let r = chained_client
        .get(format!("http://{upstream}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");

    assert_eq!(chain_vitro.ctx.store.all_flows().len(), 1);
    assert_eq!(vitro.ctx.store.all_flows().len(), 2);

    chain_vitro.abort();
    vitro.abort();
}

#[tokio::test]
async fn test_websocket_mitm_frame_capture() {
    let (vitro, _tmp) = spawn_vitro_test().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() || msg.is_binary() {
                        let _ = ws.send(msg).await;
                    }
                }
            }
        }
    });

    let stream = tokio::net::TcpStream::connect(vitro.proxy_addr)
        .await
        .unwrap();
    let req = http::Request::builder()
        .uri(format!("ws://{ws_addr}/chat"))
        .header("host", ws_addr.to_string())
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();

    let (mut ws, resp) = tokio_tungstenite::client_async(req, stream).await.unwrap();
    assert_eq!(resp.status(), 101);

    ws.send(WsMessage::Text("ping-one".into())).await.unwrap();
    let reply1 = ws.next().await.unwrap().unwrap();
    assert_eq!(reply1.into_text().unwrap(), "ping-one");

    ws.send(WsMessage::Text("ping-two".into())).await.unwrap();
    let reply2 = ws.next().await.unwrap().unwrap();
    assert_eq!(reply2.into_text().unwrap(), "ping-two");

    let _ = ws.close(None).await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let flows = vitro.ctx.store.all_flows();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].kind, FlowKind::WebSocket);
    assert!(flows[0].ws_frames.len() >= 4);
    assert_eq!(
        flows[0].ws_frames[0].payload_text.as_deref(),
        Some("ping-one")
    );

    vitro.abort();
}

#[tokio::test]
async fn test_compose_replay_har_roundtrip_and_exports() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let upstream = spawn_mock_upstream().await;
    let api = authed_api_client(&vitro.api_token);

    let composed: Value = api
        .post(format!("http://{}/api/compose", vitro.ui_addr))
        .json(&json!({
            "method": "POST",
            "url": format!("http://{upstream}/echo"),
            "headers": [{"name": "x-test", "value": "vitro"}],
            "body": "{\"compose\":1}"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = composed["id"].as_u64().unwrap();

    let replayed: Value = api
        .post(format!("http://{}/api/flows/{id}/replay", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(replayed["id"].as_u64().unwrap() > id);

    let curl = api
        .get(format!(
            "http://{}/api/flows/{id}/export/curl",
            vitro.ui_addr
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(curl.contains("curl -X 'POST'"));
    assert!(curl.contains("x-test: vitro"));

    let har: Value = api
        .get(format!("http://{}/api/har", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(har["log"]["entries"].as_array().unwrap().len(), 2);

    api.delete(format!("http://{}/api/flows", vitro.ui_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(vitro.ctx.store.all_flows().len(), 0);

    let imp: Value = api
        .post(format!("http://{}/api/har", vitro.ui_addr))
        .json(&har)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(imp["imported"], 2);
    assert_eq!(vitro.ctx.store.all_flows().len(), 2);

    vitro.abort();
}

#[test]
fn test_decoders_jwt_graphql_grpc_and_bounded_memory() {
    let token =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIiwiZXhwIjo5OTk5OTk5OTk5fQ.sig";
    let jwts = extract_jwts(&[HeaderEntry {
        name: "Authorization".into(),
        value: format!("Bearer {token}"),
    }]);
    assert_eq!(jwts.len(), 1);
    assert_eq!(jwts[0].payload["sub"], "user_42");
    assert_eq!(jwts[0].expired, Some(false));

    let gql = parse_graphql(
        Some("application/json"),
        br#"{"query":"query GetUser($id: ID!) { user(id: $id) { name } }","variables":{"id":"7"}}"#,
    )
    .unwrap();
    assert_eq!(gql.operation_name.as_deref(), Some("GetUser"));
    assert_eq!(gql.variables.unwrap()["id"], "7");

    let proto_msg: Vec<u8> = vec![0x0a, 0x05, b'h', b'e', b'l', b'l', b'o', 0x10, 42];
    let mut grpc_frame = vec![0u8];
    grpc_frame.extend_from_slice(&(proto_msg.len() as u32).to_be_bytes());
    grpc_frame.extend_from_slice(&proto_msg);
    let decoded = decode_grpc_or_protobuf(Some("application/grpc"), &grpc_frame).unwrap();
    assert_eq!(decoded["frames"][0]["fields"]["field_1"], "hello");
    assert_eq!(decoded["frames"][0]["fields"]["field_2"], 42);

    let store = Arc::new(FlowStore::new(100, 1024 * 1024));
    for i in 0..8 {
        let id = store.next_flow_id();
        store.insert(vitro::model::Flow {
            id,
            kind: FlowKind::Http,
            state: FlowState::Completed,
            method: "GET".into(),
            scheme: "http".into(),
            host: "bench.local".into(),
            port: 80,
            path: format!("/item/{i}"),
            url: format!("http://bench.local/item/{i}"),
            http_version: "HTTP/1.1".into(),
            request_headers: vec![],
            request_body: vec![],
            request_body_evicted: false,
            request_size: 0,
            status: Some(200),
            reason: Some("OK".into()),
            response_headers: vec![],
            response_body: vec![b'x'; 256 * 1024],
            response_body_evicted: false,
            response_size: 256 * 1024,
            content_type: Some("text/plain".into()),
            timing: Default::default(),
            error: None,
            matched_rules: vec![],
            ws_frames: vec![],
            llm: None,
            mcp: None,
            graphql: None,
            jwts: vec![],
            grpc_decoded: None,
            tags: vec![],
        });
    }
    let stats = store.stats("127.0.0.1:8080", "127.0.0.1:8081", "", "");
    assert_eq!(stats.total_flows, 8);
    assert!(stats.body_memory_bytes <= 1024 * 1024);
    assert!(store.get(1).unwrap().response_body_evicted);
    assert!(!store.get(8).unwrap().response_body_evicted);
}

#[tokio::test]
async fn test_onboarding_portal_and_stdio_mcp_ingest() {
    let (vitro, _tmp) = spawn_vitro_test().await;
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", vitro.proxy_addr)).unwrap())
        .build()
        .unwrap();

    let page = proxied.get("http://vitro.local/").send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(page.text().await.unwrap().contains("Vitro Debugging Proxy"));

    let crt = proxied
        .get("http://vitro.local/ca.crt")
        .send()
        .await
        .unwrap();
    assert_eq!(crt.status(), 200);
    assert!(crt.text().await.unwrap().contains("BEGIN CERTIFICATE"));

    let api = authed_api_client(&vitro.api_token);
    let res: Value = api
        .post(format!("http://{}/api/ingest/mcp", vitro.ui_addr))
        .json(&json!({
            "server": "filesystem-mcp",
            "method": "tools/call",
            "jsonrpc_id": 42,
            "params": {"name": "read_file", "arguments": {"path": "Cargo.toml"}},
            "result": {"content": [{"type": "text", "text": "[package]"}]},
            "is_notification": false,
            "duration_ms": 14
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = res["id"].as_u64().unwrap();
    let detail: Value = api
        .get(format!("http://{}/api/flows/{id}", vitro.ui_addr))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["kind"], "mcp");
    assert_eq!(detail["mcp"]["transport"], "stdio");
    assert_eq!(detail["mcp"]["method"], "tools/call");

    let ui_resp = reqwest::Client::new()
        .get(format!("http://{}/", vitro.ui_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), 200);
    let html = ui_resp.text().await.unwrap();
    assert!(html.contains("Vitro — Network, LLM &amp; MCP Workbench"));

    vitro.abort();
}
