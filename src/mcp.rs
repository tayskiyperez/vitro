//! Built-in stdio Model Context Protocol (MCP) server (`vitro mcp`).
//!
//! Exposes 8 live inspection & control tools (`list_flows`, `get_flow`,
//! `diff_flows`, `get_llm_summary`, `replay_request`, `list_rules`, `add_rule`,
//! `clear_flows`) authenticated via the local Vitro session token.

use crate::launcher::local_api_request;
use anyhow::Result;
use http::Method;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_mcp_server(ui_addr: &str, ca_dir: &Path) -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(&mut stdout, &err).await?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        if id.is_none() {
            continue;
        }

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "vitro",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(ui_addr, ca_dir, name, &args).await {
                    Ok(content) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&content).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Error: {e:#}") }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        write_json_line(&mut stdout, &response).await?;
    }

    Ok(())
}

async fn write_json_line(out: &mut tokio::io::Stdout, val: &Value) -> Result<()> {
    let s = serde_json::to_string(val)?;
    out.write_all(s.as_bytes()).await?;
    out.write_all(b"\n").await?;
    out.flush().await?;
    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "list_flows",
            "description": "List recent HTTP/HTTPS/WebSocket/gRPC/LLM/MCP flows captured by Vitro. Supports structured filters like `status:5xx`, `method:POST`, `host:api`, `is:llm`, `is:mcp`, `is:ws`, `is:err`, `>500ms`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "description": "Optional filter query" },
                    "limit": { "type": "integer", "description": "Max results (default 30)" }
                }
            }
        },
        {
            "name": "get_flow",
            "description": "Inspect full details of a captured flow by ID: headers, decoded request/response body, timing waterfall, LLM conversation/tokens/cost, MCP call, GraphQL, JWTs, gRPC, and WebSocket frames.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "integer", "description": "Flow ID" } },
                "required": ["id"]
            }
        },
        {
            "name": "diff_flows",
            "description": "Compare two captured flows side-by-side (status, timing delta, header changes, line-by-line body diff).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "a": { "type": "integer", "description": "Baseline Flow ID" },
                    "b": { "type": "integer", "description": "Comparison Flow ID" }
                },
                "required": ["a", "b"]
            }
        },
        {
            "name": "get_llm_summary",
            "description": "Get aggregated stats for all captured LLM/AI API calls: total requests, input/output/cached tokens, estimated USD spend, average TTFT, and breakdown by model/provider.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "replay_request",
            "description": "Replay a previously captured request by Flow ID through Vitro and return the new flow ID and status.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "integer", "description": "Flow ID to replay" } },
                "required": ["id"]
            }
        },
        {
            "name": "list_rules",
            "description": "List active Vitro interception rules (mock, map_local, map_remote, modify, chaos, block, breakpoint, passthrough).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "add_rule",
            "description": "Add or update a live Vitro rule (for mocking responses, injecting errors/latency, modifying headers, or setting breakpoints).",
            "inputSchema": {
                "type": "object",
                "properties": { "rule": { "type": "object", "description": "Rule object with name, enabled, match, and action" } },
                "required": ["rule"]
            }
        },
        {
            "name": "clear_flows",
            "description": "Clear all captured flows from Vitro's in-memory buffer.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

async fn dispatch_tool(ui_addr: &str, ca_dir: &Path, name: &str, args: &Value) -> Result<Value> {
    let ca = Some(ca_dir);
    match name {
        "list_flows" => {
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30);
            let filter = args.get("filter").and_then(|v| v.as_str()).unwrap_or("");
            let encoded = utf8_percent_encode(filter, NON_ALPHANUMERIC).to_string();
            let path = format!("/api/flows?limit={limit}&filter={encoded}");
            local_api_request(ui_addr, Method::GET, &path, None, ca).await
        }
        "get_flow" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow::anyhow!("missing required integer argument `id`"))?;
            local_api_request(ui_addr, Method::GET, &format!("/api/flows/{id}"), None, ca).await
        }
        "diff_flows" => {
            let a = args
                .get("a")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow::anyhow!("missing required integer argument `a`"))?;
            let b = args
                .get("b")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow::anyhow!("missing required integer argument `b`"))?;
            local_api_request(
                ui_addr,
                Method::GET,
                &format!("/api/diff?a={a}&b={b}"),
                None,
                ca,
            )
            .await
        }
        "get_llm_summary" => {
            local_api_request(ui_addr, Method::GET, "/api/llm/summary", None, ca).await
        }
        "replay_request" => {
            let id = args
                .get("id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow::anyhow!("missing required integer argument `id`"))?;
            local_api_request(
                ui_addr,
                Method::POST,
                &format!("/api/flows/{id}/replay"),
                Some(json!({})),
                ca,
            )
            .await
        }
        "list_rules" => local_api_request(ui_addr, Method::GET, "/api/rules", None, ca).await,
        "add_rule" => {
            let rule = args
                .get("rule")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing required `rule` object"))?;
            local_api_request(ui_addr, Method::POST, "/api/rules", Some(rule), ca).await
        }
        "clear_flows" => local_api_request(ui_addr, Method::DELETE, "/api/flows", None, ca).await,
        other => anyhow::bail!("unknown tool: {other}"),
    }
}
