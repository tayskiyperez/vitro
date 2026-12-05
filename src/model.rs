use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowKind {
    Http,
    Https,
    WebSocket,
    Sse,
    Grpc,
    Llm,
    Mcp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Active,
    Paused,
    Completed,
    Error,
    Blocked,
    Mocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HttpTiming {
    pub started_at: DateTime<Utc>,
    pub dns_ms: Option<u64>,
    pub connect_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub total_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsFrame {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub direction: WsDirection,
    pub opcode: String,
    pub size: usize,
    pub payload_text: Option<String>,
    pub payload_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtInfo {
    pub header_name: String,
    pub header: serde_json::Value,
    pub payload: serde_json::Value,
    pub expired: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphqlInfo {
    pub operation_name: Option<String>,
    pub query: String,
    pub variables: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmToolCall {
    pub id: Option<String>,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
    pub tool_calls: Vec<LlmToolCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LlmTrace {
    pub provider: String,
    pub model: Option<String>,
    pub streaming: bool,
    pub system_prompt: Option<String>,
    pub messages: Vec<LlmMessage>,
    pub assistant_text: String,
    pub thinking_text: Option<String>,
    pub tool_calls: Vec<LlmToolCall>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub estimated_cost_usd: Option<f64>,
    pub ttft_ms: Option<u64>,
    pub tokens_per_sec: Option<f64>,
    pub finish_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpInfo {
    pub transport: String,
    pub method: Option<String>,
    pub jsonrpc_id: Option<serde_json::Value>,
    pub params: Option<serde_json::Value>,
    pub result: Option<serde_json::Value>,
    pub error: Option<serde_json::Value>,
    pub is_notification: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: u64,
    pub kind: FlowKind,
    pub state: FlowState,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<HeaderEntry>,
    pub request_body: Vec<u8>,
    pub request_body_evicted: bool,
    pub request_size: usize,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub response_headers: Vec<HeaderEntry>,
    pub response_body: Vec<u8>,
    pub response_body_evicted: bool,
    pub response_size: usize,
    pub content_type: Option<String>,
    pub timing: HttpTiming,
    pub error: Option<String>,
    pub matched_rules: Vec<String>,
    pub ws_frames: Vec<WsFrame>,
    pub llm: Option<LlmTrace>,
    pub mcp: Option<McpInfo>,
    pub graphql: Option<GraphqlInfo>,
    pub jwts: Vec<JwtInfo>,
    pub grpc_decoded: Option<serde_json::Value>,
    pub tags: Vec<String>,
}

/// Compact representation sent in list endpoints and live stream updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSummary {
    pub id: u64,
    pub kind: FlowKind,
    pub state: FlowState,
    pub method: String,
    pub host: String,
    pub path: String,
    pub url: String,
    pub http_version: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub request_size: usize,
    pub response_size: usize,
    pub started_at: DateTime<Utc>,
    pub ttfb_ms: Option<u64>,
    pub total_ms: Option<u64>,
    pub error: Option<String>,
    pub matched_rules: Vec<String>,
    pub ws_frame_count: usize,
    pub llm_provider: Option<String>,
    pub llm_model: Option<String>,
    pub llm_tokens: Option<u64>,
    pub llm_cost_usd: Option<f64>,
    pub mcp_method: Option<String>,
    pub graphql_op: Option<String>,
    pub tags: Vec<String>,
}

/// Detailed view returned by `GET /api/flows/:id` with decoded text/JSON previews.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowDetail {
    pub id: u64,
    pub kind: FlowKind,
    pub state: FlowState,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<HeaderEntry>,
    pub request_body_text: Option<String>,
    pub request_body_base64: Option<String>,
    pub request_body_evicted: bool,
    pub request_size: usize,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub response_headers: Vec<HeaderEntry>,
    pub response_body_text: Option<String>,
    pub response_body_base64: Option<String>,
    pub response_body_evicted: bool,
    pub response_size: usize,
    pub content_type: Option<String>,
    pub timing: HttpTiming,
    pub error: Option<String>,
    pub matched_rules: Vec<String>,
    pub ws_frames: Vec<WsFrame>,
    pub llm: Option<LlmTrace>,
    pub mcp: Option<McpInfo>,
    pub graphql: Option<GraphqlInfo>,
    pub jwts: Vec<JwtInfo>,
    pub grpc_decoded: Option<serde_json::Value>,
    pub tags: Vec<String>,
}

impl Flow {
    pub fn summary(&self) -> FlowSummary {
        let llm_tokens = self
            .llm
            .as_ref()
            .and_then(|l| match (l.input_tokens, l.output_tokens) {
                (Some(i), Some(o)) => Some(i.saturating_add(o)),
                (Some(i), None) => Some(i),
                (None, Some(o)) => Some(o),
                (None, None) => None,
            });
        FlowSummary {
            id: self.id,
            kind: self.kind.clone(),
            state: self.state.clone(),
            method: self.method.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            url: self.url.clone(),
            http_version: self.http_version.clone(),
            status: self.status,
            content_type: self.content_type.clone(),
            request_size: self.request_size,
            response_size: self.response_size,
            started_at: self.timing.started_at,
            ttfb_ms: self.timing.ttfb_ms,
            total_ms: self.timing.total_ms,
            error: self.error.clone(),
            matched_rules: self.matched_rules.clone(),
            ws_frame_count: self.ws_frames.len(),
            llm_provider: self.llm.as_ref().map(|l| l.provider.clone()),
            llm_model: self.llm.as_ref().and_then(|l| l.model.clone()),
            llm_tokens,
            llm_cost_usd: self.llm.as_ref().and_then(|l| l.estimated_cost_usd),
            mcp_method: self.mcp.as_ref().and_then(|m| m.method.clone()),
            graphql_op: self.graphql.as_ref().and_then(|g| g.operation_name.clone()),
            tags: self.tags.clone(),
        }
    }

    pub fn body_memory_bytes(&self) -> usize {
        let ws_bytes: usize = self
            .ws_frames
            .iter()
            .map(|f| {
                f.payload_text.as_ref().map_or(0, |s| s.len())
                    + f.payload_base64.as_ref().map_or(0, |s| s.len())
            })
            .sum();
        self.request_body.len() + self.response_body.len() + ws_bytes
    }

    pub fn get_header<'a>(headers: &'a [HeaderEntry], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingBreakpoint {
    pub id: u64,
    pub flow_id: u64,
    pub phase: BreakpointPhase,
    pub rule_name: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub headers: Vec<HeaderEntry>,
    pub body_text: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointDecision {
    pub action: BreakpointAction,
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<Vec<HeaderEntry>>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointAction {
    Resume,
    Drop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStats {
    pub total_flows: usize,
    pub active_flows: usize,
    pub body_memory_bytes: usize,
    pub max_body_memory_bytes: usize,
    pub max_flows: usize,
    pub llm_requests: usize,
    pub llm_total_tokens: u64,
    pub llm_total_cost_usd: f64,
    pub mcp_requests: usize,
    pub pending_breakpoints: usize,
    pub proxy_addr: String,
    pub ui_addr: String,
    pub ca_path: String,
    pub ca_spki_pin: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum FlowEvent {
    FlowUpdated(Box<FlowSummary>),
    WsFrameAdded { flow_id: u64, frame: WsFrame },
    FlowsCleared,
    BreakpointPaused(Box<PendingBreakpoint>),
    BreakpointResolved { id: u64, flow_id: u64 },
    RulesUpdated,
    Stats(Box<ProxyStats>),
}
