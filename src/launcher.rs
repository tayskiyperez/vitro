use crate::ca::CertificateAuthority;
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};

const LOCAL_API_TIMEOUT: Duration = Duration::from_secs(30);
const MCP_INFLIGHT_MAX: usize = 4096;
const MCP_INFLIGHT_TTL: Duration = Duration::from_secs(300);

fn normalize_client_proxy_addr(proxy_addr: &str) -> String {
    let trimmed = proxy_addr.trim();
    if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{port}");
    }
    if let Some(port) = trimmed.strip_prefix("[::]:") {
        return format!("[::1]:{port}");
    }
    trimmed.to_string()
}

/// Environment variables injected into intercepted child processes & shells so
/// Python, Node, Go, Rust, Ruby, curl, git, npm, pip, Deno, AWS SDK, and gRPC
/// automatically route through Vitro and trust Vitro's local CA without touching OS settings.
pub fn build_intercept_env(proxy_addr: &str, ca_path: &Path) -> Vec<(String, String)> {
    let client_addr = normalize_client_proxy_addr(proxy_addr);
    let proxy_url = format!("http://{client_addr}");
    let ca_str = ca_path.to_string_lossy().to_string();

    vec![
        ("HTTP_PROXY".into(), proxy_url.clone()),
        ("HTTPS_PROXY".into(), proxy_url.clone()),
        ("ALL_PROXY".into(), proxy_url.clone()),
        ("http_proxy".into(), proxy_url.clone()),
        ("https_proxy".into(), proxy_url.clone()),
        ("all_proxy".into(), proxy_url.clone()),
        ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        ("no_proxy".into(), "localhost,127.0.0.1,::1".into()),
        ("SSL_CERT_FILE".into(), ca_str.clone()),
        ("REQUESTS_CA_BUNDLE".into(), ca_str.clone()),
        ("NODE_EXTRA_CA_CERTS".into(), ca_str.clone()),
        ("CURL_CA_BUNDLE".into(), ca_str.clone()),
        ("DENO_CERT".into(), ca_str.clone()),
        ("AWS_CA_BUNDLE".into(), ca_str.clone()),
        ("GIT_SSL_CAINFO".into(), ca_str.clone()),
        ("PIP_CERT".into(), ca_str.clone()),
        ("NPM_CONFIG_CAFILE".into(), ca_str.clone()),
        ("GRPC_DEFAULT_SSL_ROOTS_FILE_PATH".into(), ca_str.clone()),
        ("VITRO_PROXY".into(), proxy_url),
        ("VITRO_CA".into(), ca_str),
    ]
}

/// Check if a TCP service is already listening on `addr`.
pub async fn is_port_listening(addr: &str) -> bool {
    TcpStream::connect(addr).await.is_ok()
}

/// Run an arbitrary command with proxy & CA environment variables injected.
pub async fn run_intercepted_command(
    proxy_addr: &str,
    ca_path: &Path,
    program: &str,
    args: &[String],
) -> Result<i32> {
    let envs = build_intercept_env(proxy_addr, ca_path);
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .await
        .with_context(|| format!("failed to launch command '{program}'"))?;
    Ok(status.code().unwrap_or(1))
}

/// Spawn an interactive shell pre-configured to route all CLI tools through Vitro.
pub async fn run_intercepted_shell(proxy_addr: &str, ui_addr: &str, ca_path: &Path) -> Result<i32> {
    eprintln!("Vitro intercepted shell active | proxy: http://{proxy_addr} | UI: http://{ui_addr}");
    eprintln!("Every curl / python / node / git / AI CLI run here flows through Vitro. Type `exit` to leave.\n");

    let envs = build_intercept_env(proxy_addr, ca_path);

    #[cfg(target_os = "windows")]
    let mut cmd = {
        let shell = if which_exists("pwsh.exe") {
            "pwsh.exe"
        } else {
            "powershell.exe"
        };
        let mut c = Command::new(shell);
        c.args(["-NoLogo"]);
        c
    };

    #[cfg(not(target_os = "windows"))]
    let mut cmd = {
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
        Command::new(shell)
    };

    for (k, v) in envs {
        cmd.env(k, v);
    }

    let status = cmd
        .status()
        .await
        .context("failed to launch interactive shell")?;
    Ok(status.code().unwrap_or(0))
}

/// Launch an isolated Chrome/Edge/Brave/Chromium browser pinned ONLY to Vitro's CA SPKI hash.
pub async fn launch_intercepted_browser(
    proxy_addr: &str,
    ca: &CertificateAuthority,
    start_url: &str,
) -> Result<i32> {
    let browser = find_chromium_browser()
        .context("could not find Chrome, Edge, Brave, or Chromium on this system")?;

    let mut rand_buf = [0u8; 8];
    let _ = getrandom::getrandom(&mut rand_buf);
    let suffix = u64::from_le_bytes(rand_buf);
    let profile_dir = std::env::temp_dir().join(format!(
        "vitro-browser-{}-{suffix:016x}",
        std::process::id()
    ));
    std::fs::create_dir_all(&profile_dir).with_context(|| {
        format!(
            "failed to create browser profile dir {}",
            profile_dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&profile_dir, std::fs::Permissions::from_mode(0o700));
    }

    let client_proxy = normalize_client_proxy_addr(proxy_addr);
    let spki_pin = ca.spki_pin_base64();
    eprintln!(
        "Launching isolated browser: {}\n  Proxy: http://{client_proxy}\n  CA SPKI pin: {spki_pin}\n  Profile: {}",
        browser.display(),
        profile_dir.display()
    );

    let status = Command::new(&browser)
        .arg(format!("--proxy-server=http://{client_proxy}"))
        .arg(format!("--ignore-certificate-errors-spki-list={spki_pin}"))
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--")
        .arg(start_url)
        .status()
        .await
        .with_context(|| format!("failed to launch browser {}", browser.display()))?;

    let _ = std::fs::remove_dir_all(&profile_dir);
    Ok(status.code().unwrap_or(0))
}

fn find_chromium_browser() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ];

    #[cfg(target_os = "macos")]
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ];

    #[cfg(target_os = "linux")]
    let candidates = [
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/brave-browser",
        "/usr/bin/microsoft-edge",
    ];

    for p in candidates {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }

    #[cfg(target_os = "windows")]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        for rel in [
            r"Google\Chrome\Application\chrome.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ] {
            let pb = PathBuf::from(&local).join(rel);
            if pb.exists() {
                return Some(pb);
            }
        }
    }

    None
}

#[cfg(target_os = "windows")]
fn which_exists(bin: &str) -> bool {
    std::process::Command::new("where")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Transparent stdio wrapper for MCP servers (`vitro mcp-wrap -- <server_cmd>`).
/// Proxies JSON-RPC 2.0 lines untouched between client and child MCP server while
/// reporting every call, response, error, and latency to Vitro's Control API.
pub async fn run_mcp_stdio_wrapper(
    ui_addr: &str,
    ca_dir: &Path,
    program: &str,
    args: &[String],
) -> Result<i32> {
    if program.is_empty() {
        bail!("provide an MCP server command after `--`, e.g. `vitro mcp-wrap -- npx -y @modelcontextprotocol/server-filesystem .`");
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn MCP server '{program}'"))?;

    let mut child_stdin = child.stdin.take().context("child stdin unavailable")?;
    let child_stdout = child.stdout.take().context("child stdout unavailable")?;

    let server_label = format!(
        "{}{}",
        program,
        if args.is_empty() {
            String::new()
        } else {
            format!(" {}", args.join(" "))
        }
    );

    // Track in-flight JSON-RPC requests by stringified id -> (method, params, start_time)
    type InflightEntry = (String, Option<Value>, Instant);
    let inflight: std::sync::Arc<Mutex<HashMap<String, InflightEntry>>> =
        std::sync::Arc::new(Mutex::new(HashMap::new()));
    let ingest_sem = std::sync::Arc::new(Semaphore::new(16));

    let ui_c2s = ui_addr.to_string();
    let ca_c2s = ca_dir.to_path_buf();
    let label_c2s = server_label.clone();
    let inflight_c2s = std::sync::Arc::clone(&inflight);
    let sem_c2s = std::sync::Arc::clone(&ingest_sem);

    let c2s = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            if let Ok(val) = serde_json::from_str::<Value>(&line) {
                if let Some(method) = val.get("method").and_then(|v| v.as_str()) {
                    let params = val.get("params").cloned();
                    if let Some(id) = val.get("id") {
                        let mut map = inflight_c2s.lock().await;
                        if map.len() >= MCP_INFLIGHT_MAX {
                            map.retain(|_, (_, _, t)| t.elapsed() < MCP_INFLIGHT_TTL);
                            if map.len() >= MCP_INFLIGHT_MAX {
                                map.clear();
                            }
                        }
                        map.insert(id.to_string(), (method.to_string(), params, Instant::now()));
                    } else {
                        let payload = json!({
                            "server": label_c2s,
                            "method": method,
                            "jsonrpc_id": Value::Null,
                            "params": params,
                            "result": Value::Null,
                            "error": Value::Null,
                            "is_notification": true,
                            "duration_ms": 0,
                        });
                        if let Ok(permit) = sem_c2s.clone().try_acquire_owned() {
                            let ui = ui_c2s.clone();
                            let ca_d = ca_c2s.clone();
                            tokio::spawn(async move {
                                let _p = permit;
                                let _ =
                                    post_local_json(&ui, "/api/ingest/mcp", payload, Some(&ca_d))
                                        .await;
                            });
                        }
                    }
                }
            }
            if child_stdin.write_all(line.as_bytes()).await.is_err()
                || child_stdin.write_all(b"\n").await.is_err()
                || child_stdin.flush().await.is_err()
            {
                break;
            }
        }
    });

    let ui_s2c = ui_addr.to_string();
    let ca_s2c = ca_dir.to_path_buf();
    let label_s2c = server_label.clone();
    let inflight_s2c = std::sync::Arc::clone(&inflight);
    let sem_s2c = std::sync::Arc::clone(&ingest_sem);

    let s2c = tokio::spawn(async move {
        let mut reader = BufReader::new(child_stdout).lines();
        let mut out = tokio::io::stdout();
        while let Ok(Some(line)) = reader.next_line().await {
            if let Ok(val) = serde_json::from_str::<Value>(&line) {
                if let Some(id) = val.get("id") {
                    let entry = inflight_s2c.lock().await.remove(&id.to_string());
                    let (method, params, duration_ms) = match entry {
                        Some((m, p, started)) => (m, p, started.elapsed().as_millis() as u64),
                        None => (
                            val.get("method")
                                .and_then(|v| v.as_str())
                                .unwrap_or("response")
                                .to_string(),
                            val.get("params").cloned(),
                            0,
                        ),
                    };
                    let payload = json!({
                        "server": label_s2c,
                        "method": method,
                        "jsonrpc_id": id,
                        "params": params,
                        "result": val.get("result").cloned().unwrap_or(Value::Null),
                        "error": val.get("error").cloned().unwrap_or(Value::Null),
                        "is_notification": false,
                        "duration_ms": duration_ms,
                    });
                    if let Ok(permit) = sem_s2c.clone().try_acquire_owned() {
                        let ui = ui_s2c.clone();
                        let ca_d = ca_s2c.clone();
                        tokio::spawn(async move {
                            let _p = permit;
                            let _ =
                                post_local_json(&ui, "/api/ingest/mcp", payload, Some(&ca_d)).await;
                        });
                    }
                }
            }
            if out.write_all(line.as_bytes()).await.is_err()
                || out.write_all(b"\n").await.is_err()
                || out.flush().await.is_err()
            {
                break;
            }
        }
    });

    let status = child.wait().await?;
    // Allow s2c to drain any final buffered stdout lines from the child before returning.
    let _ = tokio::time::timeout(Duration::from_secs(2), s2c).await;
    c2s.abort();
    Ok(status.code().unwrap_or(0))
}

/// Load the active session token from `VITRO_TOKEN` env var or `<ca_dir>/session.token`.
pub fn load_session_token(ca_dir: Option<&Path>) -> Option<String> {
    if let Ok(t) = std::env::var("VITRO_TOKEN") {
        let trimmed = t.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let dir = ca_dir
        .map(PathBuf::from)
        .unwrap_or_else(CertificateAuthority::default_dir);
    std::fs::read_to_string(dir.join("session.token"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Minimal pure-Hyper localhost HTTP helper (avoids pulling reqwest into release binary).
pub async fn local_api_request(
    ui_addr: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
    ca_dir: Option<&Path>,
) -> Result<Value> {
    let addr = ui_addr
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');

    tokio::time::timeout(LOCAL_API_TIMEOUT, async {
        let stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("could not connect to Vitro Control API at http://{addr}"))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = match body {
            Some(v) => serde_json::to_vec(&v)?,
            None => Vec::new(),
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", addr)
            .header("content-type", "application/json")
            .header("content-length", body_bytes.len().to_string());
        if let Some(tok) = load_session_token(ca_dir) {
            builder = builder.header("x-vitro-token", tok);
        }
        let req = builder.body(Full::new(Bytes::from(body_bytes)))?;

        let resp = sender.send_request(req).await?;
        let status = resp.status();
        let collected = resp.into_body().collect().await?.to_bytes();
        if !status.is_success() {
            bail!(
                "Vitro API returned {}: {}",
                status,
                String::from_utf8_lossy(&collected)
            );
        }
        if collected.is_empty() {
            return Ok(json!({"ok": true}));
        }
        let val = serde_json::from_slice(&collected)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&collected).to_string()));
        Ok(val)
    })
    .await
    .map_err(|_| anyhow::anyhow!("Vitro Control API request timed out after 30s"))?
}

async fn post_local_json(
    ui_addr: &str,
    path: &str,
    body: Value,
    ca_dir: Option<&Path>,
) -> Result<Value> {
    local_api_request(ui_addr, Method::POST, path, Some(body), ca_dir).await
}
