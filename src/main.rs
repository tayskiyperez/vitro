use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
#[cfg(feature = "tui")]
use std::sync::Arc;
use vitro::ca::{install_ca_trust, render_qr_terminal, uninstall_ca_trust, CertificateAuthority};
use vitro::launcher::{
    is_port_listening, launch_intercepted_browser, run_intercepted_command, run_intercepted_shell,
    run_mcp_stdio_wrapper,
};
use vitro::mcp::run_mcp_server;
use vitro::model::FlowEvent;
#[cfg(feature = "tui")]
use vitro::tui::run_tui;
use vitro::{start_vitro, VitroConfig};

#[derive(Parser)]
#[command(
    name = "vitro",
    version,
    about = "Ultra-lightweight native HTTP/HTTPS/WebSocket/gRPC/LLM/MCP debugging proxy"
)]
struct Cli {
    /// Address to bind the MITM proxy server (default: 127.0.0.1:8080)
    #[arg(long, default_value = "127.0.0.1:8080", global = true)]
    proxy: String,

    /// Address to bind the Web Workbench UI & Control API (default: 127.0.0.1:8081)
    #[arg(long, default_value = "127.0.0.1:8081", global = true)]
    ui: String,

    /// Directory storing the local Vitro CA certificate, key, and session token
    #[arg(long, global = true)]
    ca_dir: Option<PathBuf>,

    /// Path to a hot-reloaded YAML rules file (defaults to ./vitro.yaml if present)
    #[arg(long, short = 'r', global = true)]
    rules: Option<PathBuf>,

    /// Comma-separated hostnames/globs to bypass TLS MITM (e.g. "*.apple.com,pinned.app")
    #[arg(long, value_delimiter = ',', global = true)]
    passthrough: Vec<String>,

    /// Optional corporate upstream HTTP proxy to chain through (e.g. "http://proxy.corp:3128")
    #[arg(long, global = true)]
    upstream_proxy: Option<String>,

    /// Maximum flows retained in memory (ring buffer)
    #[arg(long, default_value_t = 50_000, global = true)]
    max_flows: usize,

    /// Maximum MB used for captured request/response bodies before evicting oldest payloads
    #[arg(long, default_value_t = 32, global = true)]
    max_body_mb: usize,

    /// Skip upstream TLS verification (useful only for self-signed local HTTPS backends)
    #[arg(long, global = true)]
    insecure_upstream: bool,

    /// Allow creating map_local rules via HTTP Control API (disabled by default for security)
    #[arg(long, global = true)]
    allow_api_map_local: bool,

    /// Launch the interactive Ratatui terminal UI instead of printing logs
    #[arg(long)]
    tui: bool,

    /// Output compact JSONL events to stdout (ideal for CI & scripts)
    #[arg(long)]
    jsonl: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command with proxy & CA environment variables automatically injected
    Run {
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// Open an interactive shell where every CLI tool automatically routes through Vitro
    Shell,
    /// Launch an isolated Chrome/Edge/Brave browser pinned exclusively to Vitro's CA
    Browser {
        /// Initial URL to open
        #[arg(default_value = "http://127.0.0.1:8081")]
        url: String,
    },
    /// Run Vitro's built-in stdio MCP server so AI coding agents can inspect live traffic
    Mcp,
    /// Wrap any stdio MCP server to capture its JSON-RPC traffic inside Vitro
    McpWrap {
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// Install Vitro's local Root CA into the current user's OS trust store
    Trust,
    /// Remove Vitro's local Root CA from the current user's OS trust store
    Untrust,
    /// Print CA certificate path, SPKI pin, and mobile onboarding QR code
    Ca,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let ca_dir = cli.ca_dir.unwrap_or_else(CertificateAuthority::default_dir);

    let make_cfg = || VitroConfig {
        proxy_addr: cli.proxy.clone(),
        ui_addr: cli.ui.clone(),
        ca_dir: ca_dir.clone(),
        rules_file: cli.rules.clone(),
        passthrough_hosts: cli.passthrough.clone(),
        upstream_proxy: cli.upstream_proxy.clone(),
        max_flows: cli.max_flows,
        max_body_mb: cli.max_body_mb,
        insecure_upstream: cli.insecure_upstream,
        allow_api_map_local: cli.allow_api_map_local,
    };

    match cli.command {
        Some(Commands::Trust) => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            println!("{}", install_ca_trust(ca.ca_cert_path())?);
            return Ok(());
        }
        Some(Commands::Untrust) => {
            println!("{}", uninstall_ca_trust()?);
            return Ok(());
        }
        Some(Commands::Ca) => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            println!(
                "Vitro Local CA Certificate: {}",
                ca.ca_cert_path().display()
            );
            println!("Vitro Local CA Key:         {}", ca.ca_key_path().display());
            println!("SPKI SHA-256 Pin:           {}", ca.spki_pin_base64());
            println!(
                "\nWhile proxied on a phone/browser, visit http://vitro.local to install the CA."
            );
            if let Some(qr) = render_qr_terminal("http://vitro.local/ca.crt") {
                println!("\nQR for http://vitro.local/ca.crt:\n{qr}");
            }
            return Ok(());
        }
        Some(Commands::Mcp) => {
            return run_mcp_server(&cli.ui, &ca_dir).await;
        }
        Some(Commands::McpWrap { cmd }) => {
            let code = run_mcp_stdio_wrapper(&cli.ui, &ca_dir, &cmd[0], &cmd[1..]).await?;
            std::process::exit(code);
        }
        Some(Commands::Run { cmd }) => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let embedded = if !is_port_listening(&cli.proxy).await {
                let running = start_vitro(make_cfg()).await?;
                eprintln!(
                    "Vitro ephemeral proxy started on http://{} (UI: http://{})",
                    running.proxy_addr, running.ui_addr
                );
                Some(running)
            } else {
                None
            };
            let code =
                run_intercepted_command(&cli.proxy, ca.ca_cert_path(), &cmd[0], &cmd[1..]).await?;
            if let Some(r) = embedded {
                r.abort();
            }
            std::process::exit(code);
        }
        Some(Commands::Shell) => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let embedded = if !is_port_listening(&cli.proxy).await {
                Some(start_vitro(make_cfg()).await?)
            } else {
                None
            };
            let code = run_intercepted_shell(&cli.proxy, &cli.ui, ca.ca_cert_path()).await?;
            if let Some(r) = embedded {
                r.abort();
            }
            std::process::exit(code);
        }
        Some(Commands::Browser { url }) => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let embedded = if !is_port_listening(&cli.proxy).await {
                let running = start_vitro(make_cfg()).await?;
                eprintln!(
                    "Vitro proxy started on http://{} | Web UI: http://{}",
                    running.proxy_addr, running.ui_addr
                );
                Some(running)
            } else {
                None
            };
            let code = launch_intercepted_browser(&cli.proxy, &ca, &url).await?;
            if let Some(r) = embedded {
                r.abort();
            }
            std::process::exit(code);
        }
        None => {
            let running = start_vitro(make_cfg()).await?;
            if cli.tui {
                #[cfg(feature = "tui")]
                {
                    run_tui(Arc::clone(&running.ctx)).await?;
                    running.abort();
                    return Ok(());
                }
                #[cfg(not(feature = "tui"))]
                {
                    anyhow::bail!(
                        "This binary was built without the `tui` feature. Use the Web UI at http://{}",
                        running.ui_addr
                    );
                }
            }

            if !cli.jsonl {
                eprintln!("Vitro v{}", env!("CARGO_PKG_VERSION"));
                eprintln!("  Proxy:       http://{}", running.proxy_addr);
                eprintln!("  Web UI:      http://{}", running.ui_addr);
                eprintln!("  Local CA:    {}", running.ctx.ca.ca_cert_path().display());
                eprintln!("  SPKI Pin:    {}", running.ctx.ca.spki_pin_base64());
                eprintln!(
                    "  Memory Cap:  {} flows / {} MB bodies",
                    cli.max_flows, cli.max_body_mb
                );
                if let Some(ref up) = cli.upstream_proxy {
                    eprintln!("  Upstream:    {up}");
                }
                eprintln!("\nQuick start:");
                eprintln!("  vitro run -- curl https://httpbin.org/json");
                eprintln!("  vitro browser");
                eprintln!("  vitro --tui\n");
            }

            let mut rx = running.ctx.store.subscribe();
            let jsonl = cli.jsonl;
            let log_task = tokio::spawn(async move {
                loop {
                    let ev = match rx.recv().await {
                        Ok(e) => e,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    if jsonl {
                        if !matches!(ev, FlowEvent::Stats(_)) {
                            if let Ok(line) = serde_json::to_string(&ev) {
                                println!("{line}");
                            }
                        }
                    } else if let FlowEvent::FlowUpdated(s) = ev {
                        if matches!(
                            s.state,
                            vitro::model::FlowState::Completed
                                | vitro::model::FlowState::Mocked
                                | vitro::model::FlowState::Blocked
                                | vitro::model::FlowState::Error
                        ) {
                            let extra = if let Some(ref m) = s.llm_model {
                                format!(
                                    " [LLM:{m} tok={} ${:.5}]",
                                    s.llm_tokens.unwrap_or(0),
                                    s.llm_cost_usd.unwrap_or(0.0)
                                )
                            } else if let Some(ref mcp) = s.mcp_method {
                                format!(" [MCP:{mcp}]")
                            } else {
                                String::new()
                            };
                            println!(
                                "#{:<4} {:<6} {:<4} {:>5}ms  {}{}{}",
                                s.id,
                                s.method,
                                s.status
                                    .map(|c| c.to_string())
                                    .unwrap_or_else(|| "ERR".into()),
                                s.total_ms.unwrap_or(0),
                                s.host,
                                s.path,
                                extra
                            );
                        }
                    }
                }
            });

            tokio::signal::ctrl_c().await?;
            log_task.abort();
            running.abort();
        }
    }

    Ok(())
}
