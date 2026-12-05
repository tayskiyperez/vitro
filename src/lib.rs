//! Vitro library entry point: wires together the Certificate Authority,
//! bounded FlowStore, YAML RuleEngine, pooled HTTP/1.1 + HTTP/2 MITM proxy,
//! and authenticated Control API / Web Workbench UI.

pub mod api;
pub mod ca;
pub mod decoders;
pub mod launcher;
pub mod llm;
pub mod mcp;
pub mod model;
pub mod proxy;
pub mod rules;
pub mod store;
#[cfg(feature = "tui")]
pub mod tui;

use crate::api::{bind_api, generate_session_token, run_api_server};
use crate::ca::CertificateAuthority;
use crate::proxy::{bind_proxy, run_proxy_server, ProxyContext};
use crate::rules::RuleEngine;
use crate::store::{FlowStore, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FLOWS};
use anyhow::Result;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct VitroConfig {
    pub proxy_addr: String,
    pub ui_addr: String,
    pub ca_dir: PathBuf,
    pub rules_file: Option<PathBuf>,
    pub passthrough_hosts: Vec<String>,
    pub upstream_proxy: Option<String>,
    pub max_flows: usize,
    pub max_body_mb: usize,
    pub insecure_upstream: bool,
    pub allow_api_map_local: bool,
}

impl Default for VitroConfig {
    fn default() -> Self {
        Self {
            proxy_addr: "127.0.0.1:8080".into(),
            ui_addr: "127.0.0.1:8081".into(),
            ca_dir: CertificateAuthority::default_dir(),
            rules_file: None,
            passthrough_hosts: Vec::new(),
            upstream_proxy: None,
            max_flows: DEFAULT_MAX_FLOWS,
            max_body_mb: DEFAULT_MAX_BODY_BYTES / (1024 * 1024),
            insecure_upstream: false,
            allow_api_map_local: false,
        }
    }
}

pub struct RunningVitro {
    pub ctx: Arc<ProxyContext>,
    pub proxy_addr: SocketAddr,
    pub ui_addr: SocketAddr,
    pub api_token: String,
    pub proxy_task: JoinHandle<Result<()>>,
    pub api_task: JoinHandle<Result<()>>,
    pub rules_task: JoinHandle<()>,
}

impl RunningVitro {
    pub fn abort(&self) {
        self.proxy_task.abort();
        self.api_task.abort();
        self.rules_task.abort();
    }
}

/// Start both the MITM proxy server and the authenticated Control API / Web Workbench UI server.
pub async fn start_vitro(cfg: VitroConfig) -> Result<RunningVitro> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let ca = Arc::new(CertificateAuthority::load_or_create(&cfg.ca_dir)?);
    let api_token = match std::env::var("VITRO_TOKEN") {
        Ok(val)
            if val.len() >= 16
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            val
        }
        _ => generate_session_token()?,
    };

    // Persist session token inside ca_dir with atomic owner-only permissions (0600 on Unix)
    let token_path = cfg.ca_dir.join("session.token");
    crate::ca::write_owner_only(&token_path, api_token.as_bytes())?;

    let store = Arc::new(FlowStore::new(
        cfg.max_flows,
        cfg.max_body_mb.max(1) * 1024 * 1024,
    ));
    let rules = Arc::new(RuleEngine::new(
        cfg.passthrough_hosts,
        cfg.allow_api_map_local,
    ));

    if let Some(ref path) = cfg.rules_file {
        if path.exists() {
            rules.load_file(path)?;
        }
    } else {
        let default_yaml = PathBuf::from("vitro.yaml");
        if default_yaml.exists() {
            let _ = rules.load_file(&default_yaml);
        }
    }
    let rules_task = Arc::clone(&rules).spawn_hot_reload(Arc::clone(&store));

    let (proxy_listener, proxy_local) = bind_proxy(&cfg.proxy_addr).await?;
    let (api_listener, api_local) = bind_api(&cfg.ui_addr).await?;

    let upstream_tls = ProxyContext::build_upstream_tls(cfg.insecure_upstream);
    let (pooled_client, h2c_client) = ProxyContext::build_pooled_clients(&upstream_tls);

    let ctx = Arc::new(ProxyContext {
        ca,
        store,
        rules,
        upstream_tls,
        pooled_client,
        h2c_client,
        upstream_proxy: cfg.upstream_proxy,
        proxy_addr: proxy_local.to_string(),
        ui_addr: api_local.to_string(),
        api_token: api_token.clone(),
    });

    let proxy_task = tokio::spawn(run_proxy_server(proxy_listener, Arc::clone(&ctx)));
    let api_task = tokio::spawn(run_api_server(api_listener, Arc::clone(&ctx)));

    Ok(RunningVitro {
        ctx,
        proxy_addr: proxy_local,
        ui_addr: api_local,
        api_token,
        proxy_task,
        api_task,
        rules_task,
    })
}
