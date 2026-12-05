//! Memory-bounded ring-buffer store for captured flows with O(1) incremental
//! telemetry counters, structured filtering, zero-clone LLM analytics, flow
//! diffing, and interactive breakpoint synchronization.

use crate::decoders::body_to_text_or_base64;
use crate::model::{
    BreakpointAction, BreakpointDecision, BreakpointPhase, Flow, FlowEvent, FlowKind, FlowState,
    FlowSummary, HeaderEntry, PendingBreakpoint, ProxyStats, WsFrame,
};
use chrono::Utc;
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::{broadcast, oneshot};

pub const DEFAULT_MAX_FLOWS: usize = 50_000;
pub const DEFAULT_MAX_BODY_BYTES: usize = 32 * 1024 * 1024; // 32 MB bounded payload budget
pub const MAX_SINGLE_BODY_CAPTURE: usize = 4 * 1024 * 1024; // 4 MB per buffered body
pub const STREAMING_PREVIEW_CAPTURE: usize = 256 * 1024; // 256 KB preview for huge streamed bodies

/// Bounded in-memory ring-buffer store that keeps RAM strictly capped
/// even during long sessions with tens of thousands of captured requests.
pub struct FlowStore {
    next_id: AtomicU64,
    next_ws_id: AtomicU64,
    next_bp_id: AtomicU64,
    max_flows: usize,
    max_body_bytes: usize,
    inner: RwLock<StoreInner>,
    breakpoints: RwLock<BreakpointInner>,
    events_tx: broadcast::Sender<FlowEvent>,
    started_at: Instant,
}

#[derive(Default)]
struct StoreCounters {
    active_flows: usize,
    llm_requests: usize,
    llm_total_tokens: u64,
    llm_total_cost_micros: i64, // exact integer micro-dollars to avoid drift on updates
    mcp_requests: usize,
}

struct FlowContribution {
    active: bool,
    llm: bool,
    llm_tokens: u64,
    llm_cost_micros: i64,
    mcp: bool,
}

impl FlowContribution {
    fn of(flow: &Flow) -> Self {
        let (llm, llm_tokens, llm_cost_micros) = match flow.llm {
            Some(ref l) => (
                true,
                l.input_tokens
                    .unwrap_or(0)
                    .saturating_add(l.output_tokens.unwrap_or(0)),
                (l.estimated_cost_usd.unwrap_or(0.0) * 1_000_000.0).round() as i64,
            ),
            None => (false, 0, 0),
        };
        Self {
            active: matches!(flow.state, FlowState::Active | FlowState::Paused),
            llm,
            llm_tokens,
            llm_cost_micros,
            mcp: flow.mcp.is_some(),
        }
    }
}

impl StoreCounters {
    fn add(&mut self, c: &FlowContribution) {
        if c.active {
            self.active_flows += 1;
        }
        if c.llm {
            self.llm_requests += 1;
            self.llm_total_tokens = self.llm_total_tokens.saturating_add(c.llm_tokens);
            self.llm_total_cost_micros =
                self.llm_total_cost_micros.saturating_add(c.llm_cost_micros);
        }
        if c.mcp {
            self.mcp_requests += 1;
        }
    }

    fn sub(&mut self, c: &FlowContribution) {
        if c.active {
            self.active_flows = self.active_flows.saturating_sub(1);
        }
        if c.llm {
            self.llm_requests = self.llm_requests.saturating_sub(1);
            self.llm_total_tokens = self.llm_total_tokens.saturating_sub(c.llm_tokens);
            self.llm_total_cost_micros =
                self.llm_total_cost_micros.saturating_sub(c.llm_cost_micros);
        }
        if c.mcp {
            self.mcp_requests = self.mcp_requests.saturating_sub(1);
        }
    }
}

struct StoreInner {
    order: VecDeque<u64>,
    flows: HashMap<u64, Flow>,
    body_bytes: usize,
    /// Index of the oldest entry in `order` whose bodies have not yet been evicted.
    evict_cursor: usize,
    counters: StoreCounters,
}

struct BreakpointInner {
    pending: HashMap<u64, (PendingBreakpoint, oneshot::Sender<BreakpointDecision>)>,
}

impl FlowStore {
    pub fn new(max_flows: usize, max_body_bytes: usize) -> Self {
        let (events_tx, _) = broadcast::channel(2048);
        Self {
            next_id: AtomicU64::new(1),
            next_ws_id: AtomicU64::new(1),
            next_bp_id: AtomicU64::new(1),
            max_flows: max_flows.max(100),
            max_body_bytes: max_body_bytes.max(1024 * 1024),
            inner: RwLock::new(StoreInner {
                order: VecDeque::with_capacity(1024),
                flows: HashMap::with_capacity(1024),
                body_bytes: 0,
                evict_cursor: 0,
                counters: StoreCounters::default(),
            }),
            breakpoints: RwLock::new(BreakpointInner {
                pending: HashMap::new(),
            }),
            events_tx,
            started_at: Instant::now(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FlowEvent> {
        self.events_tx.subscribe()
    }

    pub fn subscriber_count(&self) -> usize {
        self.events_tx.receiver_count()
    }

    pub fn broadcast(&self, event: FlowEvent) {
        let _ = self.events_tx.send(event);
    }

    pub fn next_flow_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_ws_frame_id(&self) -> u64 {
        self.next_ws_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn insert(&self, flow: Flow) -> u64 {
        let id = flow.id;
        let summary = flow.summary();
        let mem = flow.body_memory_bytes();
        let contrib = FlowContribution::of(&flow);

        {
            let mut inner = self.inner.write();
            inner.order.push_back(id);
            inner.body_bytes += mem;
            inner.counters.add(&contrib);
            inner.flows.insert(id, flow);
            self.enforce_limits(&mut inner);
        }

        self.broadcast(FlowEvent::FlowUpdated(Box::new(summary)));
        id
    }

    pub fn update<F>(&self, id: u64, f: F) -> Option<FlowSummary>
    where
        F: FnOnce(&mut Flow),
    {
        let summary = {
            let mut inner = self.inner.write();
            let (before_mem, after_mem, before_c, after_c, summary) = {
                let flow = inner.flows.get_mut(&id)?;
                let before_mem = flow.body_memory_bytes();
                let before_c = FlowContribution::of(flow);
                f(flow);
                let after_mem = flow.body_memory_bytes();
                let after_c = FlowContribution::of(flow);
                (before_mem, after_mem, before_c, after_c, flow.summary())
            };
            inner.body_bytes = inner.body_bytes.saturating_sub(before_mem) + after_mem;
            inner.counters.sub(&before_c);
            inner.counters.add(&after_c);
            self.enforce_limits(&mut inner);
            summary
        };

        self.broadcast(FlowEvent::FlowUpdated(Box::new(summary.clone())));
        Some(summary)
    }

    pub fn add_ws_frame(&self, flow_id: u64, frame: WsFrame) {
        let updated = {
            let mut inner = self.inner.write();
            let flow = match inner.flows.get_mut(&flow_id) {
                Some(f) => f,
                None => return,
            };
            let before = flow.body_memory_bytes();
            if flow.ws_frames.len() < 2000 {
                flow.ws_frames.push(frame.clone());
            }
            let after = flow.body_memory_bytes();
            let summary = flow.summary();
            inner.body_bytes = inner.body_bytes.saturating_sub(before) + after;
            self.enforce_limits(&mut inner);
            summary
        };
        self.broadcast(FlowEvent::WsFrameAdded { flow_id, frame });
        self.broadcast(FlowEvent::FlowUpdated(Box::new(updated)));
    }

    pub fn get(&self, id: u64) -> Option<Flow> {
        self.inner.read().flows.get(&id).cloned()
    }

    pub fn list_summaries(
        &self,
        filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Vec<FlowSummary> {
        let parsed = filter.map(parse_query);
        let inner = self.inner.read();
        let mut out = Vec::with_capacity(limit.min(inner.order.len()));
        let mut skipped = 0usize;

        for id in inner.order.iter().rev() {
            if let Some(flow) = inner.flows.get(id) {
                if let Some(ref q) = parsed {
                    if !matches_query(flow, q) {
                        continue;
                    }
                }
                if skipped < offset {
                    skipped += 1;
                    continue;
                }
                out.push(flow.summary());
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    pub fn all_flows(&self) -> Vec<Flow> {
        let inner = self.inner.read();
        inner
            .order
            .iter()
            .filter_map(|id| inner.flows.get(id).cloned())
            .collect()
    }

    /// Zero-clone aggregated LLM analytics computed directly over references under read lock.
    pub fn llm_summary(&self) -> Value {
        let inner = self.inner.read();
        let mut total_requests = 0usize;
        let mut total_input = 0u64;
        let mut total_output = 0u64;
        let mut total_cache_read = 0u64;
        let mut total_cost = 0.0f64;
        let mut ttft_sum = 0u64;
        let mut ttft_count = 0u64;
        let mut by_model: HashMap<String, (String, usize, u64, u64, f64)> = HashMap::new();

        for f in inner.flows.values() {
            let Some(ref llm) = f.llm else { continue };
            total_requests += 1;
            let inp = llm.input_tokens.unwrap_or(0);
            let out = llm.output_tokens.unwrap_or(0);
            let cache = llm.cache_read_tokens.unwrap_or(0);
            let cost = llm.estimated_cost_usd.unwrap_or(0.0);
            total_input = total_input.saturating_add(inp);
            total_output = total_output.saturating_add(out);
            total_cache_read = total_cache_read.saturating_add(cache);
            total_cost += cost;
            if let Some(ttft) = llm.ttft_ms {
                ttft_sum = ttft_sum.saturating_add(ttft);
                ttft_count += 1;
            }
            let model_key = llm.model.as_deref().unwrap_or("unknown").to_string();
            let entry = by_model
                .entry(model_key)
                .or_insert_with(|| (llm.provider.clone(), 0, 0, 0, 0.0));
            entry.1 += 1;
            entry.2 = entry.2.saturating_add(inp);
            entry.3 = entry.3.saturating_add(out);
            entry.4 += cost;
        }

        let mut models: Vec<Value> = by_model
            .into_iter()
            .map(|(model, (provider, count, inp, out, cost))| {
                json!({
                    "model": model,
                    "provider": provider,
                    "requests": count,
                    "input_tokens": inp,
                    "output_tokens": out,
                    "estimated_cost_usd": (cost * 1_000_000.0).round() / 1_000_000.0,
                })
            })
            .collect();
        models.sort_by(|a, b| {
            b["requests"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["requests"].as_u64().unwrap_or(0))
        });

        json!({
            "total_requests": total_requests,
            "total_input_tokens": total_input,
            "total_output_tokens": total_output,
            "total_cache_read_tokens": total_cache_read,
            "total_tokens": total_input.saturating_add(total_output),
            "estimated_cost_usd": (total_cost * 1_000_000.0).round() / 1_000_000.0,
            "avg_ttft_ms": ttft_sum.checked_div(ttft_count),
            "by_model": models,
        })
    }

    /// Compute a clean structured diff between two captured flows (status, timing, headers, body).
    /// Clones minimal fields under a brief read lock, then decompresses and computes LCS diff lock-free.
    pub fn diff_flows(&self, id_a: u64, id_b: u64) -> Option<Value> {
        let (a_meta, a_req_h, a_res_h, a_res_b, b_meta, b_req_h, b_res_h, b_res_b) = {
            let inner = self.inner.read();
            let a = inner.flows.get(&id_a)?;
            let b = inner.flows.get(&id_b)?;
            (
                (
                    a.id,
                    a.method.clone(),
                    a.url.clone(),
                    a.status,
                    a.timing.total_ms,
                    a.response_size,
                ),
                a.request_headers.clone(),
                a.response_headers.clone(),
                a.response_body.clone(),
                (
                    b.id,
                    b.method.clone(),
                    b.url.clone(),
                    b.status,
                    b.timing.total_ms,
                    b.response_size,
                ),
                b.request_headers.clone(),
                b.response_headers.clone(),
                b.response_body.clone(),
            )
        };

        let req_headers_diff = diff_header_lists(&a_req_h, &b_req_h);
        let res_headers_diff = diff_header_lists(&a_res_h, &b_res_h);

        let (a_body_raw, _) = body_to_text_or_base64(&a_res_b, &a_res_h);
        let (b_body_raw, _) = body_to_text_or_base64(&b_res_b, &b_res_h);
        let a_body = pretty_json_if_possible(a_body_raw.as_deref().unwrap_or(""));
        let b_body = pretty_json_if_possible(b_body_raw.as_deref().unwrap_or(""));
        let body_diff = simple_line_diff(&a_body, &b_body, 600);

        let a_ms = a_meta.4.unwrap_or(0) as i64;
        let b_ms = b_meta.4.unwrap_or(0) as i64;

        Some(json!({
            "a": { "id": a_meta.0, "method": a_meta.1, "url": a_meta.2, "status": a_meta.3, "total_ms": a_meta.4, "response_size": a_meta.5 },
            "b": { "id": b_meta.0, "method": b_meta.1, "url": b_meta.2, "status": b_meta.3, "total_ms": b_meta.4, "response_size": b_meta.5 },
            "timing_delta_ms": b_ms - a_ms,
            "size_delta_bytes": (b_meta.5 as i64) - (a_meta.5 as i64),
            "request_headers_diff": req_headers_diff,
            "response_headers_diff": res_headers_diff,
            "response_body_diff": body_diff,
        }))
    }

    pub fn clear(&self) {
        let drained_bps: Vec<(PendingBreakpoint, oneshot::Sender<BreakpointDecision>)> = {
            let mut bps = self.breakpoints.write();
            bps.pending.drain().map(|(_, v)| v).collect()
        };
        for (pending, tx) in drained_bps {
            let _ = tx.send(BreakpointDecision {
                action: BreakpointAction::Drop,
                method: None,
                url: None,
                status: None,
                headers: None,
                body: None,
            });
            self.broadcast(FlowEvent::BreakpointResolved {
                id: pending.id,
                flow_id: pending.flow_id,
            });
        }
        {
            let mut inner = self.inner.write();
            inner.order.clear();
            inner.flows.clear();
            inner.body_bytes = 0;
            inner.evict_cursor = 0;
            inner.counters = StoreCounters::default();
        }
        self.broadcast(FlowEvent::FlowsCleared);
    }

    /// O(1) incremental stats snapshot — never iterates the flow map.
    pub fn stats(
        &self,
        proxy_addr: &str,
        ui_addr: &str,
        ca_path: &str,
        ca_spki_pin: &str,
    ) -> ProxyStats {
        let inner = self.inner.read();
        let bp_count = self.breakpoints.read().pending.len();

        ProxyStats {
            total_flows: inner.flows.len(),
            active_flows: inner.counters.active_flows,
            body_memory_bytes: inner.body_bytes,
            max_body_memory_bytes: self.max_body_bytes,
            max_flows: self.max_flows,
            llm_requests: inner.counters.llm_requests,
            llm_total_tokens: inner.counters.llm_total_tokens,
            llm_total_cost_usd: (inner.counters.llm_total_cost_micros.max(0) as f64) / 1_000_000.0,
            mcp_requests: inner.counters.mcp_requests,
            pending_breakpoints: bp_count,
            proxy_addr: proxy_addr.to_string(),
            ui_addr: ui_addr.to_string(),
            ca_path: ca_path.to_string(),
            ca_spki_pin: ca_spki_pin.to_string(),
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    /// Pause a live request or response at a breakpoint and await user decision.
    #[allow(clippy::too_many_arguments)]
    pub async fn wait_breakpoint(
        &self,
        flow_id: u64,
        phase: BreakpointPhase,
        rule_name: String,
        method: String,
        url: String,
        status: Option<u16>,
        headers: Vec<HeaderEntry>,
        body_text: String,
    ) -> BreakpointDecision {
        let bp_id = self.next_bp_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let entry = PendingBreakpoint {
            id: bp_id,
            flow_id,
            phase,
            rule_name,
            method,
            url,
            status,
            headers,
            body_text,
            created_at: Utc::now(),
        };

        self.update(flow_id, |f| {
            f.state = FlowState::Paused;
        });

        {
            let mut bps = self.breakpoints.write();
            bps.pending.insert(bp_id, (entry.clone(), tx));
        }
        self.broadcast(FlowEvent::BreakpointPaused(Box::new(entry)));

        struct BreakpointGuard<'a> {
            store: &'a FlowStore,
            bp_id: u64,
            flow_id: u64,
        }
        impl Drop for BreakpointGuard<'_> {
            fn drop(&mut self) {
                let removed = self.store.breakpoints.write().pending.remove(&self.bp_id);
                if removed.is_some() {
                    self.store.update(self.flow_id, |f| {
                        if f.state == FlowState::Paused {
                            f.state = FlowState::Error;
                            f.error = Some("client disconnected while paused at breakpoint".into());
                        }
                    });
                    self.store.broadcast(FlowEvent::BreakpointResolved {
                        id: self.bp_id,
                        flow_id: self.flow_id,
                    });
                }
            }
        }
        let _guard = BreakpointGuard {
            store: self,
            bp_id,
            flow_id,
        };

        let decision = rx.await.unwrap_or(BreakpointDecision {
            action: BreakpointAction::Resume,
            method: None,
            url: None,
            status: None,
            headers: None,
            body: None,
        });
        decision
    }

    pub fn list_breakpoints(&self) -> Vec<PendingBreakpoint> {
        let bps = self.breakpoints.read();
        let mut list: Vec<_> = bps.pending.values().map(|(p, _)| p.clone()).collect();
        list.sort_by_key(|p| p.id);
        list
    }

    pub fn resolve_breakpoint(&self, bp_id: u64, decision: BreakpointDecision) -> bool {
        let removed = {
            let mut bps = self.breakpoints.write();
            bps.pending.remove(&bp_id)
        };
        if let Some((pending, tx)) = removed {
            let _ = tx.send(decision);
            self.broadcast(FlowEvent::BreakpointResolved {
                id: bp_id,
                flow_id: pending.flow_id,
            });
            true
        } else {
            false
        }
    }

    fn enforce_limits(&self, inner: &mut StoreInner) {
        // 1. Cap total number of tracked flows
        while inner.order.len() > self.max_flows {
            if let Some(oldest_id) = inner.order.pop_front() {
                if let Some(removed) = inner.flows.remove(&oldest_id) {
                    inner.body_bytes = inner.body_bytes.saturating_sub(removed.body_memory_bytes());
                    inner.counters.sub(&FlowContribution::of(&removed));
                }
                inner.evict_cursor = inner.evict_cursor.saturating_sub(1);
            }
        }

        // 2. Evict oldest bodies while retaining metadata when payload budget is exceeded.
        // Wrap around to index 0 if early flows accumulated body/WS bytes after `evict_cursor` passed them.
        for pass in 0..2 {
            let mut freed_in_pass = 0usize;
            while inner.body_bytes > self.max_body_bytes && inner.evict_cursor < inner.order.len() {
                let candidate_id = inner.order[inner.evict_cursor];
                inner.evict_cursor += 1;
                if let Some(flow) = inner.flows.get_mut(&candidate_id) {
                    let freed = flow.body_memory_bytes();
                    if freed > 0 {
                        if !flow.request_body.is_empty() {
                            flow.request_body.clear();
                            flow.request_body.shrink_to_fit();
                            flow.request_body_evicted = true;
                        }
                        if !flow.response_body.is_empty() {
                            flow.response_body.clear();
                            flow.response_body.shrink_to_fit();
                            flow.response_body_evicted = true;
                        }
                        if !flow.ws_frames.is_empty() {
                            flow.ws_frames.clear();
                            flow.ws_frames.shrink_to_fit();
                        }
                        inner.body_bytes = inner.body_bytes.saturating_sub(freed);
                        freed_in_pass = freed_in_pass.saturating_add(freed);
                    }
                }
            }
            if inner.body_bytes <= self.max_body_bytes || (pass == 1 && freed_in_pass == 0) {
                break;
            }
            if inner.evict_cursor >= inner.order.len() {
                inner.evict_cursor = 0;
            }
        }
    }
}

fn diff_header_lists(a: &[HeaderEntry], b: &[HeaderEntry]) -> Vec<Value> {
    let mut map_a: HashMap<String, Vec<String>> = HashMap::new();
    let mut map_b: HashMap<String, Vec<String>> = HashMap::new();
    for h in a {
        map_a
            .entry(h.name.to_ascii_lowercase())
            .or_default()
            .push(h.value.clone());
    }
    for h in b {
        map_b
            .entry(h.name.to_ascii_lowercase())
            .or_default()
            .push(h.value.clone());
    }
    let keys: std::collections::BTreeSet<String> =
        map_a.keys().chain(map_b.keys()).cloned().collect();

    let mut changes = Vec::new();
    for k in keys {
        match (map_a.get(&k), map_b.get(&k)) {
            (Some(va), Some(vb)) if va != vb => {
                changes.push(json!({
                    "name": k,
                    "kind": "changed",
                    "a": va.join(", "),
                    "b": vb.join(", "),
                }));
            }
            (Some(va), None) => {
                changes.push(json!({"name": k, "kind": "removed", "a": va.join(", ")}));
            }
            (None, Some(vb)) => {
                changes.push(json!({"name": k, "kind": "added", "b": vb.join(", ")}));
            }
            _ => {}
        }
    }
    changes
}

fn pretty_json_if_possible(s: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(s) {
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| s.to_string())
    } else {
        s.to_string()
    }
}

/// Compact LCS line diff capped to `max_lines` so large payloads never stall the API.
fn simple_line_diff(a: &str, b: &str, max_lines: usize) -> Vec<Value> {
    let la: Vec<&str> = a.lines().take(max_lines).collect();
    let lb: Vec<&str> = b.lines().take(max_lines).collect();
    let n = la.len();
    let m = lb.len();

    // Fast path for identical bodies
    if la == lb {
        return vec![];
    }

    // Use O(n*m) LCS only on bounded inputs; fall back to side-by-side when huge.
    if n * m <= 250_000 {
        let mut dp = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if la[i] == lb[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if la[i] == lb[j] {
                out.push(json!({"op": "same", "line": la[i]}));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push(json!({"op": "del", "line": la[i]}));
                i += 1;
            } else {
                out.push(json!({"op": "add", "line": lb[j]}));
                j += 1;
            }
        }
        while i < n {
            out.push(json!({"op": "del", "line": la[i]}));
            i += 1;
        }
        while j < m {
            out.push(json!({"op": "add", "line": lb[j]}));
            j += 1;
        }
        out
    } else {
        let mut out = Vec::new();
        for l in la.iter().take(200) {
            out.push(json!({"op": "del", "line": l}));
        }
        for l in lb.iter().take(200) {
            out.push(json!({"op": "add", "line": l}));
        }
        out
    }
}

/// Structured query language for instant flow filtering:
/// supports `method:POST`, `status:4xx`, `status:500`, `host:api`, `is:llm`, `is:mcp`,
/// `is:ws`, `is:grpc`, `is:graphql`, `is:err`, `is:mock`, `>500ms`, and free-text terms.
struct ParsedQuery {
    terms: Vec<QueryTerm>,
}

enum QueryTerm {
    Method(String),
    Host(String),
    StatusExact(u16),
    StatusClass(u16),
    Kind(FlowKind),
    IsError,
    IsMock,
    IsGraphql,
    MinDurationMs(u64),
    FreeText(String),
}

fn parse_query(input: &str) -> ParsedQuery {
    let mut terms = Vec::new();
    for raw in input.split_whitespace() {
        let lower = raw.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("method:") {
            terms.push(QueryTerm::Method(val.to_string()));
        } else if let Some(val) = lower.strip_prefix("host:") {
            terms.push(QueryTerm::Host(val.to_string()));
        } else if let Some(val) = lower.strip_prefix("status:") {
            if val.ends_with("xx") && val.len() == 3 {
                if let Ok(class) = val[0..1].parse::<u16>() {
                    terms.push(QueryTerm::StatusClass(class));
                    continue;
                }
            }
            if let Ok(code) = val.parse::<u16>() {
                terms.push(QueryTerm::StatusExact(code));
            }
        } else if let Some(val) = lower.strip_prefix("is:") {
            match val {
                "llm" | "ai" => terms.push(QueryTerm::Kind(FlowKind::Llm)),
                "mcp" => terms.push(QueryTerm::Kind(FlowKind::Mcp)),
                "ws" | "websocket" => terms.push(QueryTerm::Kind(FlowKind::WebSocket)),
                "sse" => terms.push(QueryTerm::Kind(FlowKind::Sse)),
                "grpc" => terms.push(QueryTerm::Kind(FlowKind::Grpc)),
                "err" | "error" => terms.push(QueryTerm::IsError),
                "mock" | "mocked" => terms.push(QueryTerm::IsMock),
                "graphql" | "gql" => terms.push(QueryTerm::IsGraphql),
                _ => terms.push(QueryTerm::FreeText(lower)),
            }
        } else if let Some(ms_str) = lower.strip_prefix('>').and_then(|s| s.strip_suffix("ms")) {
            if let Ok(ms) = ms_str.parse::<u64>() {
                terms.push(QueryTerm::MinDurationMs(ms));
            }
        } else {
            terms.push(QueryTerm::FreeText(lower));
        }
    }
    ParsedQuery { terms }
}

fn matches_query(flow: &Flow, q: &ParsedQuery) -> bool {
    for term in &q.terms {
        let ok = match term {
            QueryTerm::Method(m) => flow.method.eq_ignore_ascii_case(m),
            QueryTerm::Host(h) => flow.host.to_ascii_lowercase().contains(h),
            QueryTerm::StatusExact(c) => flow.status == Some(*c),
            QueryTerm::StatusClass(cls) => flow.status.map(|s| s / 100 == *cls).unwrap_or(false),
            QueryTerm::Kind(k) => match k {
                FlowKind::Llm => flow.llm.is_some() || flow.kind == FlowKind::Llm,
                FlowKind::Mcp => flow.mcp.is_some() || flow.kind == FlowKind::Mcp,
                other => flow.kind == *other,
            },
            QueryTerm::IsError => {
                flow.state == FlowState::Error
                    || flow.error.is_some()
                    || flow.status.map(|s| s >= 400).unwrap_or(false)
            }
            QueryTerm::IsMock => flow.state == FlowState::Mocked,
            QueryTerm::IsGraphql => flow.graphql.is_some(),
            QueryTerm::MinDurationMs(ms) => flow.timing.total_ms.unwrap_or(0) >= *ms,
            QueryTerm::FreeText(t) => {
                flow.url.to_ascii_lowercase().contains(t)
                    || flow.method.to_ascii_lowercase().contains(t)
                    || flow
                        .llm
                        .as_ref()
                        .and_then(|l| l.model.as_ref())
                        .map(|m| m.to_ascii_lowercase().contains(t))
                        .unwrap_or(false)
                    || flow
                        .mcp
                        .as_ref()
                        .and_then(|m| m.method.as_ref())
                        .map(|m| m.to_ascii_lowercase().contains(t))
                        .unwrap_or(false)
                    || flow
                        .graphql
                        .as_ref()
                        .and_then(|g| g.operation_name.as_ref())
                        .map(|n| n.to_ascii_lowercase().contains(t))
                        .unwrap_or(false)
                    || flow
                        .content_type
                        .as_ref()
                        .map(|c| c.to_ascii_lowercase().contains(t))
                        .unwrap_or(false)
                    || flow.status.map(|s| s.to_string() == *t).unwrap_or(false)
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpTiming, LlmTrace};

    fn dummy_flow(id: u64, status: u16, method: &str, host: &str, ms: u64) -> Flow {
        Flow {
            id,
            kind: FlowKind::Https,
            state: FlowState::Completed,
            method: method.into(),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            path: "/api/test".into(),
            url: format!("https://{host}/api/test"),
            http_version: "HTTP/2".into(),
            request_headers: vec![HeaderEntry {
                name: "x-ver".into(),
                value: format!("{id}"),
            }],
            request_body: Vec::new(),
            request_body_evicted: false,
            request_size: 0,
            status: Some(status),
            reason: Some("OK".into()),
            response_headers: vec![HeaderEntry {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            response_body: format!("{{\"id\":{id},\"status\":\"ok\"}}").into_bytes(),
            response_body_evicted: false,
            response_size: 24,
            content_type: Some("application/json".into()),
            timing: HttpTiming {
                total_ms: Some(ms),
                ..Default::default()
            },
            error: None,
            matched_rules: vec![],
            ws_frames: vec![],
            llm: None,
            mcp: None,
            graphql: None,
            jwts: vec![],
            grpc_decoded: None,
            tags: vec![],
        }
    }

    #[test]
    fn incremental_counters_stay_accurate_across_updates_and_clear() {
        let store = FlowStore::new(100, 2 * 1024 * 1024);
        let mut f1 = dummy_flow(1, 200, "POST", "api.openai.com", 400);
        f1.state = FlowState::Active;
        store.insert(f1);

        let st1 = store.stats("", "", "", "");
        assert_eq!(st1.active_flows, 1);
        assert_eq!(st1.llm_requests, 0);

        store.update(1, |f| {
            f.state = FlowState::Completed;
            f.llm = Some(LlmTrace {
                provider: "openai".into(),
                model: Some("gpt-4o".into()),
                input_tokens: Some(1000),
                output_tokens: Some(250),
                estimated_cost_usd: Some(0.005),
                ..Default::default()
            });
        });

        let st2 = store.stats("", "", "", "");
        assert_eq!(st2.active_flows, 0);
        assert_eq!(st2.llm_requests, 1);
        assert_eq!(st2.llm_total_tokens, 1250);
        assert!((st2.llm_total_cost_usd - 0.005).abs() < 1e-6);

        store.clear();
        let st3 = store.stats("", "", "", "");
        assert_eq!(st3.total_flows, 0);
        assert_eq!(st3.llm_requests, 0);
        assert_eq!(st3.llm_total_tokens, 0);
    }

    #[test]
    fn structured_filter_and_flow_diff_work() {
        let store = FlowStore::new(100, 2 * 1024 * 1024);
        store.insert(dummy_flow(1, 200, "GET", "api.example.com", 120));
        store.insert(dummy_flow(2, 503, "POST", "payments.example.com", 850));

        assert_eq!(
            store.list_summaries(Some("status:5xx >500ms"), 10, 0).len(),
            1
        );
        assert_eq!(
            store
                .list_summaries(Some("method:GET host:api"), 10, 0)
                .len(),
            1
        );
        assert_eq!(store.list_summaries(Some("is:err"), 10, 0).len(), 1);

        let diff = store.diff_flows(1, 2).unwrap();
        assert_eq!(diff["timing_delta_ms"], 730);
        assert!(!diff["request_headers_diff"].as_array().unwrap().is_empty());
        assert!(!diff["response_body_diff"].as_array().unwrap().is_empty());
    }
}
