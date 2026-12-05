use crate::decoders::decode_body_bytes;
use crate::model::{Flow, FlowKind, LlmMessage, LlmToolCall, LlmTrace, McpInfo};
use serde_json::Value;
use std::collections::BTreeMap;

/// Analyze a flow for LLM (OpenAI, Anthropic, Gemini, Ollama, compatible APIs)
/// and MCP (Model Context Protocol JSON-RPC 2.0) semantics.
pub fn analyze_flow(flow: &mut Flow) {
    let req_bytes = decode_body_bytes(
        &flow.request_body,
        Flow::get_header(&flow.request_headers, "content-encoding"),
    );
    let res_bytes = decode_body_bytes(
        &flow.response_body,
        Flow::get_header(&flow.response_headers, "content-encoding"),
    );

    if let Some(mcp) = detect_mcp(&flow.path, &req_bytes, &res_bytes) {
        flow.mcp = Some(mcp);
        flow.kind = FlowKind::Mcp;
        if !flow.tags.iter().any(|t| t == "mcp") {
            flow.tags.push("mcp".into());
        }
    }

    if let Some(mut trace) = detect_and_parse_llm(
        &flow.host,
        &flow.path,
        &req_bytes,
        &res_bytes,
        flow.content_type.as_deref(),
        flow.timing.ttfb_ms,
        flow.timing.total_ms,
    ) {
        if let (Some(out_tok), Some(total_ms)) = (trace.output_tokens, flow.timing.total_ms) {
            let gen_ms = total_ms.saturating_sub(trace.ttft_ms.unwrap_or(0)).max(1);
            trace.tokens_per_sec = Some((out_tok as f64) / (gen_ms as f64 / 1000.0));
        }
        trace.estimated_cost_usd = estimate_cost_usd(
            trace.model.as_deref(),
            trace.input_tokens,
            trace.output_tokens,
            trace.cache_read_tokens,
            trace.cache_write_tokens,
        );
        flow.llm = Some(trace);
        flow.kind = FlowKind::Llm;
        if !flow.tags.iter().any(|t| t == "llm") {
            flow.tags.push("llm".into());
        }
    }
}

pub fn detect_provider(host: &str, path: &str, req_json: Option<&Value>) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();

    if h.contains("anthropic.com") || p.ends_with("/v1/messages") {
        return Some("anthropic");
    }
    if h.contains("generativelanguage.googleapis.com")
        || h.contains("aiplatform.googleapis.com")
        || p.contains("generatecontent")
    {
        return Some("gemini");
    }
    if (p.ends_with("/api/chat") || p.ends_with("/api/generate"))
        && req_json.and_then(|v| v.get("model")).is_some()
    {
        return Some("ollama");
    }
    if h.contains("openai.com")
        || h.contains("openrouter.ai")
        || h.contains("api.groq.com")
        || h.contains("api.deepseek.com")
        || h.contains("api.x.ai")
        || h.contains("api.mistral.ai")
        || h.contains("api.together.xyz")
        || h.contains("api.fireworks.ai")
        || p.contains("/chat/completions")
        || p.ends_with("/v1/responses")
    {
        return Some(if h.contains("openrouter") {
            "openrouter"
        } else if h.contains("groq") {
            "groq"
        } else if h.contains("deepseek") {
            "deepseek"
        } else if h.contains("x.ai") {
            "xai"
        } else {
            "openai"
        });
    }

    // Fallback: any JSON request with `model` + (`messages` or `input`) looks OpenAI-compatible
    if let Some(obj) = req_json.and_then(|v| v.as_object()) {
        if obj.contains_key("model") && (obj.contains_key("messages") || obj.contains_key("input"))
        {
            return Some("openai-compat");
        }
    }
    None
}

fn detect_and_parse_llm(
    host: &str,
    path: &str,
    req_bytes: &[u8],
    res_bytes: &[u8],
    res_ct: Option<&str>,
    ttfb_ms: Option<u64>,
    _total_ms: Option<u64>,
) -> Option<LlmTrace> {
    let req_json: Option<Value> = serde_json::from_slice(req_bytes).ok();
    let provider = detect_provider(host, path, req_json.as_ref())?;

    let mut trace = LlmTrace {
        provider: provider.to_string(),
        ttft_ms: ttfb_ms,
        ..Default::default()
    };

    // --- 1. Parse Request ---
    if let Some(ref req) = req_json {
        trace.model = req
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| extract_gemini_model_from_path(path));
        trace.streaming = req
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| path.to_ascii_lowercase().contains("stream"));

        // System prompt (Anthropic top-level `system`, Gemini `systemInstruction`, OpenAI `instructions`)
        if let Some(sys) = req.get("system") {
            trace.system_prompt = Some(extract_text_content(sys));
        } else if let Some(sys) = req.get("instructions").and_then(|v| v.as_str()) {
            trace.system_prompt = Some(sys.to_string());
        } else if let Some(sys) = req.get("systemInstruction") {
            trace.system_prompt = Some(extract_gemini_parts(sys));
        }

        // OpenAI / Anthropic / Ollama messages
        if let Some(msgs) = req.get("messages").and_then(|v| v.as_array()) {
            for m in msgs {
                let role = m
                    .get("role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user")
                    .to_string();
                let content = m
                    .get("content")
                    .map(extract_text_content)
                    .unwrap_or_default();
                let tool_calls = extract_message_tool_calls(m);
                if (role == "system" || role == "developer") && trace.system_prompt.is_none() {
                    trace.system_prompt = Some(content.clone());
                }
                trace.messages.push(LlmMessage {
                    role,
                    content,
                    tool_calls,
                });
            }
        } else if let Some(contents) = req.get("contents").and_then(|v| v.as_array()) {
            // Gemini request messages
            for c in contents {
                let role = c
                    .get("role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user")
                    .to_string();
                let content = extract_gemini_parts(c);
                trace.messages.push(LlmMessage {
                    role,
                    content,
                    tool_calls: Vec::new(),
                });
            }
        } else if let Some(input) = req.get("input") {
            // OpenAI Responses API
            trace.messages.push(LlmMessage {
                role: "user".into(),
                content: extract_text_content(input),
                tool_calls: Vec::new(),
            });
        } else if let Some(prompt) = req.get("prompt").and_then(|v| v.as_str()) {
            trace.messages.push(LlmMessage {
                role: "user".into(),
                content: prompt.to_string(),
                tool_calls: Vec::new(),
            });
        }
    } else if provider == "gemini" {
        trace.model = extract_gemini_model_from_path(path);
    }

    // --- 2. Parse Response (SSE, NDJSON, or single JSON) ---
    if !res_bytes.is_empty() {
        let ct_lower = res_ct.unwrap_or("").to_ascii_lowercase();
        let res_str = String::from_utf8_lossy(res_bytes);
        let is_sse = ct_lower.contains("text/event-stream")
            || res_str.contains("\ndata:")
            || res_str.starts_with("data:");

        if is_sse {
            trace.streaming = true;
            parse_sse_response(provider, &res_str, &mut trace);
        } else if ct_lower.contains("x-ndjson")
            || (provider == "ollama" && res_str.trim().contains('\n'))
        {
            trace.streaming = true;
            parse_ndjson_ollama(&res_str, &mut trace);
        } else if let Ok(val) = serde_json::from_slice::<Value>(res_bytes) {
            parse_json_response(provider, &val, &mut trace);
        }
    }

    Some(trace)
}

fn parse_json_response(provider: &str, val: &Value, trace: &mut LlmTrace) {
    if trace.model.is_none() {
        trace.model = val
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }

    match provider {
        "anthropic" => {
            if let Some(blocks) = val.get("content").and_then(|v| v.as_array()) {
                let mut thinking = String::new();
                for b in blocks {
                    match b.get("type").and_then(|t| t.as_str()) {
                        Some("text") => {
                            if let Some(t) = b.get("text").and_then(|v| v.as_str()) {
                                trace.assistant_text.push_str(t);
                            }
                        }
                        Some("thinking") => {
                            if let Some(t) = b.get("thinking").and_then(|v| v.as_str()) {
                                thinking.push_str(t);
                            }
                        }
                        Some("tool_use") => {
                            trace.tool_calls.push(LlmToolCall {
                                id: b.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                                name: b
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("tool")
                                    .to_string(),
                                arguments: b
                                    .get("input")
                                    .map(|i| serde_json::to_string_pretty(i).unwrap_or_default())
                                    .unwrap_or_default(),
                            });
                        }
                        _ => {}
                    }
                }
                if !thinking.is_empty() {
                    trace.thinking_text = Some(thinking);
                }
            }
            trace.finish_reason = val
                .get("stop_reason")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(u) = val.get("usage") {
                trace.input_tokens = u.get("input_tokens").and_then(|v| v.as_u64());
                trace.output_tokens = u.get("output_tokens").and_then(|v| v.as_u64());
                trace.cache_read_tokens = u.get("cache_read_input_tokens").and_then(|v| v.as_u64());
                trace.cache_write_tokens = u
                    .get("cache_creation_input_tokens")
                    .and_then(|v| v.as_u64());
            }
        }
        "gemini" => {
            if let Some(cands) = val.get("candidates").and_then(|v| v.as_array()) {
                if let Some(first) = cands.first() {
                    if let Some(content) = first.get("content") {
                        extract_gemini_response_parts(content, trace);
                    }
                    trace.finish_reason = first
                        .get("finishReason")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                }
            }
            if let Some(u) = val.get("usageMetadata") {
                trace.input_tokens = u.get("promptTokenCount").and_then(|v| v.as_u64());
                trace.output_tokens = u.get("candidatesTokenCount").and_then(|v| v.as_u64());
                trace.cache_read_tokens = u.get("cachedContentTokenCount").and_then(|v| v.as_u64());
            }
        }
        "ollama" => {
            if let Some(t) = val
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|v| v.as_str())
                .or_else(|| val.get("response").and_then(|v| v.as_str()))
            {
                trace.assistant_text.push_str(t);
            }
            trace.input_tokens = val.get("prompt_eval_count").and_then(|v| v.as_u64());
            trace.output_tokens = val.get("eval_count").and_then(|v| v.as_u64());
        }
        _ => {
            // OpenAI chat completions + Responses API
            if let Some(choices) = val.get("choices").and_then(|v| v.as_array()) {
                if let Some(first) = choices.first() {
                    if let Some(msg) = first.get("message") {
                        if let Some(t) = msg.get("content").and_then(|v| v.as_str()) {
                            trace.assistant_text.push_str(t);
                        }
                        if let Some(r) = msg
                            .get("reasoning_content")
                            .or_else(|| msg.get("reasoning"))
                            .and_then(|v| v.as_str())
                        {
                            trace.thinking_text = Some(r.to_string());
                        }
                        trace.tool_calls.extend(extract_message_tool_calls(msg));
                    }
                    trace.finish_reason = first
                        .get("finish_reason")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                }
            } else if let Some(output) = val.get("output").and_then(|v| v.as_array()) {
                // OpenAI Responses API
                for item in output {
                    if let Some(content) = item.get("content").and_then(|v| v.as_array()) {
                        for part in content {
                            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                trace.assistant_text.push_str(t);
                            }
                        }
                    }
                    if item.get("type").and_then(|v| v.as_str()) == Some("function_call") {
                        trace.tool_calls.push(LlmToolCall {
                            id: item
                                .get("call_id")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string()),
                            name: item
                                .get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("function")
                                .to_string(),
                            arguments: item
                                .get("arguments")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        });
                    }
                }
            }
            if let Some(u) = val.get("usage") {
                trace.input_tokens = u
                    .get("prompt_tokens")
                    .or_else(|| u.get("input_tokens"))
                    .and_then(|v| v.as_u64());
                trace.output_tokens = u
                    .get("completion_tokens")
                    .or_else(|| u.get("output_tokens"))
                    .and_then(|v| v.as_u64());
                trace.cache_read_tokens = u
                    .get("prompt_tokens_details")
                    .or_else(|| u.get("input_tokens_details"))
                    .and_then(|d| d.get("cached_tokens"))
                    .and_then(|v| v.as_u64());
            }
        }
    }
}

fn parse_sse_response(provider: &str, body: &str, trace: &mut LlmTrace) {
    let mut thinking = String::new();
    let mut tool_acc: BTreeMap<usize, LlmToolCall> = BTreeMap::new();

    for line in body.lines() {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else {
            continue;
        };

        if trace.model.is_none() {
            if let Some(m) = ev
                .get("model")
                .or_else(|| ev.get("message").and_then(|m| m.get("model")))
                .and_then(|v| v.as_str())
            {
                trace.model = Some(m.to_string());
            }
        }

        match provider {
            "anthropic" => match ev.get("type").and_then(|v| v.as_str()) {
                Some("message_start") => {
                    if let Some(u) = ev.get("message").and_then(|m| m.get("usage")) {
                        trace.input_tokens = u.get("input_tokens").and_then(|v| v.as_u64());
                        trace.cache_read_tokens =
                            u.get("cache_read_input_tokens").and_then(|v| v.as_u64());
                        trace.cache_write_tokens = u
                            .get("cache_creation_input_tokens")
                            .and_then(|v| v.as_u64());
                    }
                }
                Some("content_block_start") => {
                    let idx = ev.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    if let Some(cb) = ev.get("content_block") {
                        if cb.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                            tool_acc.insert(
                                idx,
                                LlmToolCall {
                                    id: cb
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string()),
                                    name: cb
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("tool")
                                        .to_string(),
                                    arguments: String::new(),
                                },
                            );
                        }
                    }
                }
                Some("content_block_delta") => {
                    let idx = ev.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    if let Some(delta) = ev.get("delta") {
                        match delta.get("type").and_then(|v| v.as_str()) {
                            Some("text_delta") => {
                                if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                                    trace.assistant_text.push_str(t);
                                }
                            }
                            Some("thinking_delta") => {
                                if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                                    thinking.push_str(t);
                                }
                            }
                            Some("input_json_delta") => {
                                if let Some(part) =
                                    delta.get("partial_json").and_then(|v| v.as_str())
                                {
                                    if let Some(tc) = tool_acc.get_mut(&idx) {
                                        tc.arguments.push_str(part);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Some("message_delta") => {
                    if let Some(r) = ev
                        .get("delta")
                        .and_then(|d| d.get("stop_reason"))
                        .and_then(|v| v.as_str())
                    {
                        trace.finish_reason = Some(r.to_string());
                    }
                    if let Some(u) = ev.get("usage") {
                        if let Some(o) = u.get("output_tokens").and_then(|v| v.as_u64()) {
                            trace.output_tokens = Some(o);
                        }
                    }
                }
                _ => {}
            },
            "gemini" => {
                parse_json_response("gemini", &ev, trace);
            }
            _ => {
                // OpenAI Chat Completions SSE + Responses API SSE
                if let Some(choices) = ev.get("choices").and_then(|v| v.as_array()) {
                    if let Some(first) = choices.first() {
                        if let Some(delta) = first.get("delta") {
                            if let Some(t) = delta.get("content").and_then(|v| v.as_str()) {
                                trace.assistant_text.push_str(t);
                            }
                            if let Some(r) = delta
                                .get("reasoning_content")
                                .or_else(|| delta.get("reasoning"))
                                .and_then(|v| v.as_str())
                            {
                                thinking.push_str(r);
                            }
                            if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                                for tc in tcs {
                                    let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0)
                                        as usize;
                                    let entry =
                                        tool_acc.entry(idx).or_insert_with(|| LlmToolCall {
                                            id: None,
                                            name: String::new(),
                                            arguments: String::new(),
                                        });
                                    if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                                        entry.id = Some(id.to_string());
                                    }
                                    if let Some(f) = tc.get("function") {
                                        if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                                            entry.name.push_str(name);
                                        }
                                        if let Some(args) =
                                            f.get("arguments").and_then(|v| v.as_str())
                                        {
                                            entry.arguments.push_str(args);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(fr) = first.get("finish_reason").and_then(|v| v.as_str()) {
                            trace.finish_reason = Some(fr.to_string());
                        }
                    }
                } else if ev.get("type").and_then(|v| v.as_str())
                    == Some("response.output_text.delta")
                {
                    if let Some(d) = ev.get("delta").and_then(|v| v.as_str()) {
                        trace.assistant_text.push_str(d);
                    }
                } else if ev.get("type").and_then(|v| v.as_str()) == Some("response.completed") {
                    if let Some(resp) = ev.get("response") {
                        let prev_text = if !trace.assistant_text.is_empty() {
                            Some(trace.assistant_text.clone())
                        } else {
                            None
                        };
                        parse_json_response("openai", resp, trace);
                        if let Some(t) = prev_text {
                            trace.assistant_text = t;
                        }
                    }
                }

                if let Some(u) = ev.get("usage") {
                    if let Some(i) = u
                        .get("prompt_tokens")
                        .or_else(|| u.get("input_tokens"))
                        .and_then(|v| v.as_u64())
                    {
                        trace.input_tokens = Some(i);
                    }
                    if let Some(o) = u
                        .get("completion_tokens")
                        .or_else(|| u.get("output_tokens"))
                        .and_then(|v| v.as_u64())
                    {
                        trace.output_tokens = Some(o);
                    }
                    if let Some(c) = u
                        .get("prompt_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                        .and_then(|v| v.as_u64())
                    {
                        trace.cache_read_tokens = Some(c);
                    }
                }
            }
        }
    }

    if !thinking.is_empty() {
        trace.thinking_text = Some(thinking);
    }
    if !tool_acc.is_empty() {
        trace.tool_calls.extend(tool_acc.into_values());
    }
}

fn parse_ndjson_ollama(body: &str, trace: &mut LlmTrace) {
    for line in body.lines() {
        let Ok(ev) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        parse_json_response("ollama", &ev, trace);
    }
}

fn extract_text_content(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::new();
        for item in arr {
            if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                out.push(t.to_string());
            } else if let Some(c) = item.get("content") {
                out.push(extract_text_content(c));
            } else if item.get("type").and_then(|v| v.as_str()) == Some("image_url") {
                out.push("[image]".to_string());
            }
        }
        return out.join("\n");
    }
    val.to_string()
}

fn extract_message_tool_calls(msg: &Value) -> Vec<LlmToolCall> {
    let mut out = Vec::new();
    if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
        for tc in tcs {
            let f = tc.get("function");
            out.push(LlmToolCall {
                id: tc.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()),
                name: f
                    .and_then(|x| x.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("tool")
                    .to_string(),
                arguments: f
                    .and_then(|x| x.get("arguments"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    out
}

fn extract_gemini_parts(obj: &Value) -> String {
    obj.get("parts")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|part| part.get("text").and_then(|v| v.as_str()))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

fn extract_gemini_response_parts(obj: &Value, trace: &mut LlmTrace) {
    if let Some(parts) = obj.get("parts").and_then(|p| p.as_array()) {
        for part in parts {
            let is_thought = part
                .get("thought")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                if is_thought {
                    trace
                        .thinking_text
                        .get_or_insert_with(String::new)
                        .push_str(t);
                } else {
                    trace.assistant_text.push_str(t);
                }
            }
            if let Some(fc) = part.get("functionCall") {
                trace.tool_calls.push(LlmToolCall {
                    id: None,
                    name: fc
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("function")
                        .to_string(),
                    arguments: fc
                        .get("args")
                        .map(|a| serde_json::to_string_pretty(a).unwrap_or_default())
                        .unwrap_or_default(),
                });
            }
        }
    }
}

fn extract_gemini_model_from_path(path: &str) -> Option<String> {
    let idx = path.find("/models/")?;
    let rest = &path[idx + 8..];
    let model = rest.split(':').next()?.split('?').next()?;
    if model.is_empty() {
        None
    } else {
        Some(model.to_string())
    }
}

/// Approximate USD pricing per 1M tokens (input, output) for common 2025-2026 models.
/// Accounts for provider-specific cache token accounting (Anthropic reports cache reads/writes
/// separately from `input_tokens`; OpenAI/Gemini include cached tokens inside `prompt_tokens`).
pub fn estimate_cost_usd(
    model: Option<&str>,
    input: Option<u64>,
    output: Option<u64>,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
) -> Option<f64> {
    let m = model?.to_ascii_lowercase();
    let is_anthropic = m.contains("claude");
    let (in_per_m, out_per_m) = if m.contains("claude-opus") || m.contains("claude-3-opus") {
        (15.0, 75.0)
    } else if is_anthropic && m.contains("sonnet") {
        (3.0, 15.0)
    } else if is_anthropic && m.contains("haiku") {
        (0.80, 4.0)
    } else if m.contains("gpt-4o-mini") || m.contains("gpt-4.1-mini") || m.contains("o4-mini") {
        (0.15, 0.60)
    } else if m.contains("gpt-4.1-nano") || m.contains("gpt-5-nano") {
        (0.10, 0.40)
    } else if m.contains("gpt-5") || m.contains("gpt-4.1") || m.contains("gpt-4o") {
        (2.50, 10.0)
    } else if m.contains("o3") || m.contains("o1") {
        (10.0, 40.0)
    } else if m.contains("gemini") && m.contains("flash-lite") {
        (0.075, 0.30)
    } else if m.contains("gemini") && m.contains("flash") {
        (0.15, 0.60)
    } else if m.contains("gemini") && m.contains("pro") {
        (1.25, 10.0)
    } else if m.contains("deepseek-reasoner") || m.contains("deepseek-r1") {
        (0.55, 2.19)
    } else if m.contains("deepseek") {
        (0.27, 1.10)
    } else if m.contains("grok") {
        (3.0, 15.0)
    } else {
        return None;
    };

    let inp = input.unwrap_or(0) as f64;
    let out = output.unwrap_or(0) as f64;
    let cached = cache_read.unwrap_or(0) as f64;
    let written = cache_write.unwrap_or(0) as f64;
    let cost = if is_anthropic {
        (inp * in_per_m + cached * in_per_m * 0.1 + written * in_per_m * 1.25 + out * out_per_m)
            / 1_000_000.0
    } else {
        let billable_in = (inp - cached).max(0.0);
        (billable_in * in_per_m + cached * in_per_m * 0.1 + out * out_per_m) / 1_000_000.0
    };
    Some((cost * 1_000_000.0).round() / 1_000_000.0)
}

/// Detect Model Context Protocol (MCP) JSON-RPC 2.0 traffic over HTTP/SSE.
fn detect_mcp(path: &str, req_bytes: &[u8], res_bytes: &[u8]) -> Option<McpInfo> {
    let req_json: Option<Value> = serde_json::from_slice(req_bytes).ok();
    let res_json: Option<Value> = parse_json_or_first_sse_json(res_bytes);

    let is_jsonrpc = req_json
        .as_ref()
        .and_then(|v| v.get("jsonrpc"))
        .and_then(|v| v.as_str())
        == Some("2.0")
        || res_json
            .as_ref()
            .and_then(|v| v.get("jsonrpc"))
            .and_then(|v| v.as_str())
            == Some("2.0");

    if !is_jsonrpc {
        return None;
    }

    let method = req_json
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let path_lower = path.to_ascii_lowercase();
    let method_is_mcp = method.as_deref().is_some_and(|m| {
        m == "initialize"
            || m == "ping"
            || m.starts_with("tools/")
            || m.starts_with("resources/")
            || m.starts_with("prompts/")
            || m.starts_with("notifications/")
            || m.starts_with("sampling/")
            || m.starts_with("logging/")
            || m.starts_with("roots/")
            || m.starts_with("completion/")
    });

    if !method_is_mcp && !path_lower.contains("mcp") {
        return None;
    }

    let jsonrpc_id = req_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .or_else(|| res_json.as_ref().and_then(|v| v.get("id")))
        .cloned();
    let is_notification = jsonrpc_id.is_none() && method.is_some();

    Some(McpInfo {
        transport: "http".into(),
        method,
        jsonrpc_id,
        params: req_json.and_then(|v| v.get("params").cloned()),
        result: res_json.as_ref().and_then(|v| v.get("result").cloned()),
        error: res_json.as_ref().and_then(|v| v.get("error").cloned()),
        is_notification,
    })
}

fn parse_json_or_first_sse_json(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        return Some(v);
    }
    let s = std::str::from_utf8(bytes).ok()?;
    for line in s.lines() {
        if let Some(d) = line.trim().strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(d.trim()) {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FlowState, HeaderEntry, HttpTiming};
    use serde_json::json;

    fn mk_flow(host: &str, path: &str, req: &[u8], res: &[u8], ct: &str) -> Flow {
        Flow {
            id: 1,
            kind: FlowKind::Https,
            state: FlowState::Completed,
            method: "POST".into(),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            path: path.into(),
            url: format!("https://{host}{path}"),
            http_version: "HTTP/2".into(),
            request_headers: vec![HeaderEntry {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            request_body: req.to_vec(),
            request_body_evicted: false,
            request_size: req.len(),
            status: Some(200),
            reason: Some("OK".into()),
            response_headers: vec![HeaderEntry {
                name: "content-type".into(),
                value: ct.into(),
            }],
            response_body: res.to_vec(),
            response_body_evicted: false,
            response_size: res.len(),
            content_type: Some(ct.into()),
            timing: HttpTiming {
                ttfb_ms: Some(100),
                total_ms: Some(1100),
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
    fn provider_detection_covers_major_apis() {
        assert_eq!(
            detect_provider("api.anthropic.com", "/v1/messages", None),
            Some("anthropic")
        );
        assert_eq!(
            detect_provider(
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.5-pro:generateContent",
                None
            ),
            Some("gemini")
        );
        assert_eq!(
            detect_provider("api.openai.com", "/v1/chat/completions", None),
            Some("openai")
        );
        assert_eq!(
            detect_provider("openrouter.ai", "/api/v1/chat/completions", None),
            Some("openrouter")
        );
        assert_eq!(
            detect_provider("api.deepseek.com", "/chat/completions", None),
            Some("deepseek")
        );
        let ollama_req = json!({"model": "llama3", "messages": []});
        assert_eq!(
            detect_provider("localhost", "/api/chat", Some(&ollama_req)),
            Some("ollama")
        );
        let compat_req =
            json!({"model": "custom-7b", "messages": [{"role": "user", "content": "hi"}]});
        assert_eq!(
            detect_provider("internal.lan", "/infer", Some(&compat_req)),
            Some("openai-compat")
        );
        assert_eq!(detect_provider("example.com", "/health", None), None);
    }

    #[test]
    fn gemini_parses_thoughts_function_calls_and_usage() {
        let req = serde_json::to_vec(&json!({
            "systemInstruction": {"parts": [{"text": "Be precise"}]},
            "contents": [{"role": "user", "parts": [{"text": "List files"}]}]
        }))
        .unwrap();
        let res = serde_json::to_vec(&json!({
            "candidates": [{
                "content": {
                    "parts": [
                        {"thought": true, "text": "Need to call list_dir."},
                        {"text": "Checking directory."},
                        {"functionCall": {"name": "list_dir", "args": {"path": "."}}}
                    ]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 400,
                "candidatesTokenCount": 60,
                "cachedContentTokenCount": 100
            }
        }))
        .unwrap();

        let mut flow = mk_flow(
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            &req,
            &res,
            "application/json",
        );
        analyze_flow(&mut flow);
        let llm = flow.llm.expect("expected gemini trace");
        assert_eq!(llm.provider, "gemini");
        assert_eq!(llm.model.as_deref(), Some("gemini-2.5-pro"));
        assert_eq!(llm.system_prompt.as_deref(), Some("Be precise"));
        assert_eq!(llm.thinking_text.as_deref(), Some("Need to call list_dir."));
        assert_eq!(llm.assistant_text, "Checking directory.");
        assert_eq!(llm.tool_calls.len(), 1);
        assert_eq!(llm.tool_calls[0].name, "list_dir");
        assert_eq!(llm.input_tokens, Some(400));
        assert_eq!(llm.output_tokens, Some(60));
        assert_eq!(llm.cache_read_tokens, Some(100));
        assert!(llm.estimated_cost_usd.unwrap() > 0.0);
        assert!(llm.tokens_per_sec.unwrap() > 50.0);
    }

    #[test]
    fn ollama_ndjson_streaming_reassembles() {
        let req = br#"{"model":"qwen2.5","messages":[{"role":"user","content":"Hi"}]}"#;
        let res = concat!(
            "{\"model\":\"qwen2.5\",\"message\":{\"role\":\"assistant\",\"content\":\"Hel\"}}\n",
            "{\"model\":\"qwen2.5\",\"message\":{\"role\":\"assistant\",\"content\":\"lo!\"},\"prompt_eval_count\":12,\"eval_count\":4,\"done\":true}\n"
        );
        let mut flow = mk_flow(
            "127.0.0.1",
            "/api/chat",
            req,
            res.as_bytes(),
            "application/x-ndjson",
        );
        analyze_flow(&mut flow);
        let llm = flow.llm.expect("expected ollama trace");
        assert_eq!(llm.provider, "ollama");
        assert!(llm.streaming);
        assert_eq!(llm.assistant_text, "Hello!");
        assert_eq!(llm.input_tokens, Some(12));
        assert_eq!(llm.output_tokens, Some(4));
    }

    #[test]
    fn cost_estimation_applies_cache_discount() {
        let anth_full = estimate_cost_usd(
            Some("claude-sonnet-4"),
            Some(1_000_000),
            Some(0),
            Some(0),
            None,
        )
        .unwrap();
        let anth_cached = estimate_cost_usd(
            Some("claude-sonnet-4"),
            Some(0),
            Some(0),
            Some(1_000_000),
            None,
        )
        .unwrap();
        let oai_cached = estimate_cost_usd(
            Some("gpt-4o"),
            Some(1_000_000),
            Some(0),
            Some(1_000_000),
            None,
        )
        .unwrap();
        assert!((anth_full - 3.0).abs() < 1e-6);
        assert!((anth_cached - 0.3).abs() < 1e-6);
        assert!((oai_cached - 0.25).abs() < 1e-6);
        assert_eq!(
            estimate_cost_usd(
                Some("unknown-local-model"),
                Some(100),
                Some(100),
                None,
                None
            ),
            None
        );
    }

    #[test]
    fn mcp_detects_sse_response_and_notifications() {
        let req = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let mut flow = mk_flow("127.0.0.1", "/mcp", req, b"", "application/json");
        analyze_flow(&mut flow);
        let mcp = flow.mcp.expect("expected mcp notification");
        assert!(mcp.is_notification);
        assert_eq!(mcp.method.as_deref(), Some("notifications/initialized"));

        let req2 = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;
        let res2 =
            b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[]}}\n\n";
        let mut flow2 = mk_flow("127.0.0.1", "/rpc", req2, res2, "text/event-stream");
        analyze_flow(&mut flow2);
        let mcp2 = flow2.mcp.expect("expected mcp SSE response");
        assert!(!mcp2.is_notification);
        assert_eq!(mcp2.result.unwrap()["tools"], json!([]));
    }
}
