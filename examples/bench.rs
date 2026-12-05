//! Native Rust concurrent throughput & latency benchmark for Vitro.
//!
//! Run with:
//!   cargo run --release --example bench

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use vitro::{start_vitro, VitroConfig};

const PAYLOAD: &[u8] = br#"{"ok":true,"service":"bench","items":[1,2,3,4,5]}"#;
const WORKERS: usize = 32;
const REQS_PER_WORKER: usize = 500; // 16,000 total keep-alive proxied requests

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Spawn zero-overhead in-process Hyper HTTP/1.1 keep-alive upstream
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("content-length", PAYLOAD.len().to_string())
                            .body(Full::new(Bytes::from_static(PAYLOAD)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 2. Start Vitro in-process
    let tmp_dir = std::env::temp_dir().join(format!("vitro-native-bench-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let vitro = start_vitro(VitroConfig {
        proxy_addr: "127.0.0.1:0".into(),
        ui_addr: "127.0.0.1:0".into(),
        ca_dir: tmp_dir.clone(),
        max_flows: 50_000,
        max_body_mb: 32,
        ..Default::default()
    })
    .await?;

    let proxy_addr = vitro.proxy_addr;
    let target_url = Arc::new(format!("http://{up_addr}/bench"));
    let target_host = Arc::new(up_addr.to_string());

    // Warmup
    {
        let tcp = TcpStream::connect(proxy_addr).await?;
        let _ = tcp.set_nodelay(true);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        for _ in 0..50 {
            let req = Request::builder()
                .uri(target_url.as_str())
                .header("host", target_host.as_str())
                .body(Full::new(Bytes::new()))?;
            let resp = sender.send_request(req).await?;
            let _ = resp.into_body().collect().await?;
        }
    }

    // 3. Benchmark concurrent keep-alive workers
    let total_reqs = WORKERS * REQS_PER_WORKER;
    let t_global = Instant::now();
    let mut handles = Vec::with_capacity(WORKERS);

    for _ in 0..WORKERS {
        let url = Arc::clone(&target_url);
        let host = Arc::clone(&target_host);
        handles.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut lats_us = Vec::with_capacity(REQS_PER_WORKER);
            for _ in 0..REQS_PER_WORKER {
                let t0 = Instant::now();
                let req = Request::builder()
                    .uri(url.as_str())
                    .header("host", host.as_str())
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(bytes.len(), PAYLOAD.len());
                lats_us.push(t0.elapsed().as_micros() as u64);
            }
            lats_us
        }));
    }

    let mut all_lats = Vec::with_capacity(total_reqs);
    for h in handles {
        all_lats.extend(h.await?);
    }
    let elapsed = t_global.elapsed();
    all_lats.sort_unstable();

    let rps = (total_reqs as f64) / elapsed.as_secs_f64();
    let p50 = all_lats[all_lats.len() * 50 / 100] as f64 / 1000.0;
    let p95 = all_lats[all_lats.len() * 95 / 100] as f64 / 1000.0;
    let p99 = all_lats[all_lats.len() * 99 / 100] as f64 / 1000.0;
    let stats = vitro.ctx.store.stats("", "", "", "");

    println!("Vitro Native Rust Benchmark ({total_reqs} requests, {WORKERS} keep-alive workers)");
    println!("  Elapsed:        {:.2} s", elapsed.as_secs_f64());
    println!("  Throughput:     {rps:.0} req/s");
    println!("  Latency p50:    {p50:.2} ms");
    println!("  Latency p95:    {p95:.2} ms");
    println!("  Latency p99:    {p99:.2} ms");
    println!("  Captured flows: {}", stats.total_flows);
    println!(
        "  Body store mem: {:.2} MB (cap: {:.0} MB)",
        stats.body_memory_bytes as f64 / (1024.0 * 1024.0),
        stats.max_body_memory_bytes as f64 / (1024.0 * 1024.0)
    );

    vitro.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}
