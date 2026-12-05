use crate::model::{
    Flow, FlowDetail, FlowKind, FlowState, GraphqlInfo, HeaderEntry, HttpTiming, JwtInfo,
};
use anyhow::{Context, Result};
use base64::Engine;
use chrono::{DateTime, Utc};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use serde_json::{json, Value};
use std::io::Read;

const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

/// Transparently decompress gzip, deflate, or brotli payloads for inspection.
pub fn decode_body_bytes(raw: &[u8], content_encoding: Option<&str>) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let Some(enc) = content_encoding else {
        return raw.to_vec();
    };
    let lower = enc.trim().to_ascii_lowercase();

    let decoded = if lower.contains("gzip") {
        let mut d = GzDecoder::new(raw).take(MAX_DECOMPRESSED_BYTES as u64);
        let mut buf = Vec::new();
        d.read_to_end(&mut buf).ok().map(|_| buf)
    } else if lower.contains("br") {
        let mut d =
            brotli_decompressor::Decompressor::new(raw, 4096).take(MAX_DECOMPRESSED_BYTES as u64);
        let mut buf = Vec::new();
        d.read_to_end(&mut buf).ok().map(|_| buf)
    } else if lower.contains("deflate") {
        // RFC 9110 §8.4.2 specifies zlib-wrapped deflate (RFC 1950); fall back to raw deflate (RFC 1951).
        let mut zlib = ZlibDecoder::new(raw).take(MAX_DECOMPRESSED_BYTES as u64);
        let mut buf = Vec::new();
        if zlib.read_to_end(&mut buf).is_ok() {
            Some(buf)
        } else {
            let mut raw_dec = DeflateDecoder::new(raw).take(MAX_DECOMPRESSED_BYTES as u64);
            let mut raw_buf = Vec::new();
            raw_dec.read_to_end(&mut raw_buf).ok().map(|_| raw_buf)
        }
    } else {
        None
    };

    decoded.unwrap_or_else(|| raw.to_vec())
}

pub fn body_to_text_or_base64(
    raw: &[u8],
    headers: &[HeaderEntry],
) -> (Option<String>, Option<String>) {
    if raw.is_empty() {
        return (None, None);
    }
    let enc = Flow::get_header(headers, "content-encoding");
    let decoded = decode_body_bytes(raw, enc);

    match std::str::from_utf8(&decoded) {
        Ok(s) if !looks_binary(s) => (Some(s.to_string()), None),
        _ => (
            None,
            Some(base64::engine::general_purpose::STANDARD.encode(&decoded)),
        ),
    }
}

fn looks_binary(s: &str) -> bool {
    let bytes = s.as_bytes();
    let sample = &bytes[..bytes.len().min(512)];
    let ctrl = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    ctrl > sample.len() / 16
}

pub fn build_flow_detail(flow: &Flow) -> FlowDetail {
    let (request_body_text, request_body_base64) =
        body_to_text_or_base64(&flow.request_body, &flow.request_headers);
    let (response_body_text, response_body_base64) =
        body_to_text_or_base64(&flow.response_body, &flow.response_headers);

    FlowDetail {
        id: flow.id,
        kind: flow.kind.clone(),
        state: flow.state.clone(),
        method: flow.method.clone(),
        scheme: flow.scheme.clone(),
        host: flow.host.clone(),
        port: flow.port,
        path: flow.path.clone(),
        url: flow.url.clone(),
        http_version: flow.http_version.clone(),
        request_headers: flow.request_headers.clone(),
        request_body_text,
        request_body_base64,
        request_body_evicted: flow.request_body_evicted,
        request_size: flow.request_size,
        status: flow.status,
        reason: flow.reason.clone(),
        response_headers: flow.response_headers.clone(),
        response_body_text,
        response_body_base64,
        response_body_evicted: flow.response_body_evicted,
        response_size: flow.response_size,
        content_type: flow.content_type.clone(),
        timing: flow.timing.clone(),
        error: flow.error.clone(),
        matched_rules: flow.matched_rules.clone(),
        ws_frames: flow.ws_frames.clone(),
        llm: flow.llm.clone(),
        mcp: flow.mcp.clone(),
        graphql: flow.graphql.clone(),
        jwts: flow.jwts.clone(),
        grpc_decoded: flow.grpc_decoded.clone(),
        tags: flow.tags.clone(),
    }
}

/// Extract and decode JWT tokens from request/response headers.
pub fn extract_jwts(headers: &[HeaderEntry]) -> Vec<JwtInfo> {
    let mut out = Vec::new();
    for h in headers {
        let val = h.value.trim();
        let candidate = val
            .strip_prefix("Bearer ")
            .or_else(|| val.strip_prefix("bearer "))
            .unwrap_or(val);

        let parts: Vec<&str> = candidate.split('.').collect();
        if parts.len() != 3 || parts[0].len() < 4 || parts[1].len() < 4 {
            continue;
        }
        let Ok(h_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[0]) else {
            continue;
        };
        let Ok(p_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]) else {
            continue;
        };
        let Ok(header_json) = serde_json::from_slice::<Value>(&h_bytes) else {
            continue;
        };
        let Ok(payload_json) = serde_json::from_slice::<Value>(&p_bytes) else {
            continue;
        };
        if !header_json.is_object() || !payload_json.is_object() {
            continue;
        }
        let expired = payload_json
            .get("exp")
            .and_then(|v| v.as_i64())
            .map(|exp| Utc::now().timestamp() > exp);

        out.push(JwtInfo {
            header_name: h.name.clone(),
            header: header_json,
            payload: payload_json,
            expired,
        });
    }
    out
}

/// Detect and parse GraphQL requests.
pub fn parse_graphql(content_type: Option<&str>, body: &[u8]) -> Option<GraphqlInfo> {
    if body.is_empty() {
        return None;
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.contains("application/graphql") {
        let query = std::str::from_utf8(body).ok()?.to_string();
        let op = infer_graphql_op_name(&query);
        return Some(GraphqlInfo {
            operation_name: op,
            query,
            variables: None,
        });
    }

    let val: Value = serde_json::from_slice(body).ok()?;
    let obj = val.as_object()?;
    let query = obj.get("query")?.as_str()?.trim();
    if !(query.contains('{')
        && (query.starts_with("query")
            || query.starts_with("mutation")
            || query.starts_with("subscription")
            || query.starts_with('{')))
    {
        return None;
    }
    let operation_name = obj
        .get("operationName")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| infer_graphql_op_name(query));
    let variables = obj.get("variables").cloned();
    Some(GraphqlInfo {
        operation_name,
        query: query.to_string(),
        variables,
    })
}

fn infer_graphql_op_name(query: &str) -> Option<String> {
    let trimmed = query.trim();
    for kw in ["query ", "mutation ", "subscription "] {
        if let Some(rest) = trimmed.strip_prefix(kw) {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

/// Schema-less gRPC (5-byte framed) and raw Protobuf wire-format decoder.
pub fn decode_grpc_or_protobuf(content_type: Option<&str>, body: &[u8]) -> Option<Value> {
    let ct = content_type?.to_ascii_lowercase();
    if body.is_empty() {
        return None;
    }

    if ct.contains("application/grpc") {
        const MAX_GRPC_FRAMES: usize = 64;
        let mut frames = Vec::new();
        let mut pos = 0usize;
        let mut total_decoded_bytes = 0usize;
        while frames.len() < MAX_GRPC_FRAMES {
            let Some(hdr) = body.get(pos..).and_then(|s| s.get(..5)) else {
                break;
            };
            let compressed = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            pos = match pos.checked_add(5) {
                Some(p) => p,
                None => break,
            };
            let Some(slice) = body.get(pos..).and_then(|s| s.get(..len)) else {
                break;
            };
            pos = match pos.checked_add(len) {
                Some(p) => p,
                None => break,
            };
            let remaining_budget = MAX_DECOMPRESSED_BYTES.saturating_sub(total_decoded_bytes);
            if remaining_budget == 0 {
                break;
            }
            let payload = if compressed == 1 {
                let mut d = GzDecoder::new(slice).take(remaining_budget as u64);
                let mut buf = Vec::new();
                if d.read_to_end(&mut buf).is_ok() {
                    buf
                } else {
                    slice[..slice.len().min(remaining_budget)].to_vec()
                }
            } else {
                slice[..slice.len().min(remaining_budget)].to_vec()
            };
            total_decoded_bytes = total_decoded_bytes.saturating_add(payload.len());
            let decoded = decode_protobuf_message(&payload, 0)
                .unwrap_or_else(|| json!({ "raw_hex": hex_encode(&payload) }));
            frames.push(json!({
                "compressed": compressed == 1,
                "length": len,
                "fields": decoded,
            }));
        }
        if !frames.is_empty() {
            return Some(json!({ "protocol": "grpc", "frames": frames }));
        }
    } else if ct.contains("protobuf") {
        if let Some(fields) = decode_protobuf_message(body, 0) {
            return Some(json!({ "protocol": "protobuf", "fields": fields }));
        }
    }
    None
}

fn decode_protobuf_message(bytes: &[u8], depth: usize) -> Option<Value> {
    if depth > 6 || bytes.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let mut map = serde_json::Map::new();

    while pos < bytes.len() {
        let (tag, next) = read_varint(bytes, pos)?;
        pos = next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }

        let val = match wire_type {
            0 => {
                let (v, next) = read_varint(bytes, pos)?;
                pos = next;
                json!(v)
            }
            1 => {
                let raw_slice = bytes.get(pos..)?.get(..8)?;
                let raw = u64::from_le_bytes(raw_slice.try_into().ok()?);
                let f = f64::from_bits(raw);
                pos = pos.checked_add(8)?;
                if f.is_finite() {
                    json!({ "fixed64": raw, "f64": f })
                } else {
                    json!(raw)
                }
            }
            2 => {
                let (len_u64, next) = read_varint(bytes, pos)?;
                pos = next;
                let len = usize::try_from(len_u64).ok()?;
                let slice = bytes.get(pos..)?.get(..len)?;
                pos = pos.checked_add(len)?;
                if let Ok(s) = std::str::from_utf8(slice) {
                    if !looks_binary(s) {
                        json!(s)
                    } else if let Some(nested) = decode_protobuf_message(slice, depth + 1) {
                        nested
                    } else {
                        json!(format!("hex:{}", hex_encode(slice)))
                    }
                } else if let Some(nested) = decode_protobuf_message(slice, depth + 1) {
                    nested
                } else {
                    json!(format!("hex:{}", hex_encode(slice)))
                }
            }
            5 => {
                let raw_slice = bytes.get(pos..)?.get(..4)?;
                let raw = u32::from_le_bytes(raw_slice.try_into().ok()?);
                let f = f32::from_bits(raw);
                pos = pos.checked_add(4)?;
                if f.is_finite() {
                    json!({ "fixed32": raw, "f32": f })
                } else {
                    json!(raw)
                }
            }
            _ => return None,
        };

        let key = format!("field_{field_num}");
        match map.get_mut(&key) {
            Some(Value::Array(arr)) => arr.push(val),
            Some(prev) => {
                let old = prev.take();
                *prev = Value::Array(vec![old, val]);
            }
            None => {
                map.insert(key, val);
            }
        }
    }

    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

fn read_varint(bytes: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while pos < bytes.len() && shift < 64 {
        let b = bytes[pos];
        pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().min(64) * 2);
    for b in bytes.iter().take(64) {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    if bytes.len() > 64 {
        out.push_str("...");
    }
    out
}

// --- Code export generators ---

pub fn to_curl(flow: &Flow) -> String {
    let mut cmd = format!(
        "curl -X '{}' '{}'",
        shell_escape(&flow.method),
        shell_escape(&flow.url)
    );
    for h in &flow.request_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        cmd.push_str(&format!(
            " \\\n  -H '{}: {}'",
            shell_escape(&h.name),
            shell_escape(&h.value)
        ));
    }
    let (text, _) = body_to_text_or_base64(&flow.request_body, &flow.request_headers);
    if let Some(body) = text {
        if !body.is_empty() {
            cmd.push_str(&format!(" \\\n  --data-raw '{}'", shell_escape(&body)));
        }
    }
    cmd
}

pub fn to_fetch(flow: &Flow) -> String {
    let mut headers_obj = serde_json::Map::new();
    for h in &flow.request_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        headers_obj.insert(h.name.clone(), Value::String(h.value.clone()));
    }
    let headers_json =
        serde_json::to_string_pretty(&Value::Object(headers_obj)).unwrap_or_default();
    let url_lit = serde_json::to_string(&flow.url).unwrap_or_else(|_| "\"\"".into());
    let method_lit = serde_json::to_string(&flow.method).unwrap_or_else(|_| "\"GET\"".into());
    let (text, _) = body_to_text_or_base64(&flow.request_body, &flow.request_headers);

    if let Some(body) = text.filter(|b| !b.is_empty()) {
        let body_lit = serde_json::to_string(&body).unwrap_or_default();
        format!(
            "const res = await fetch({url_lit}, {{\n  method: {method_lit},\n  headers: {headers_json},\n  body: {body_lit},\n}});\nconsole.log(res.status, await res.text());"
        )
    } else {
        format!(
            "const res = await fetch({url_lit}, {{\n  method: {method_lit},\n  headers: {headers_json},\n}});\nconsole.log(res.status, await res.text());"
        )
    }
}

pub fn to_python_requests(flow: &Flow) -> String {
    let mut headers_lines = Vec::new();
    for h in &flow.request_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "connection" | "proxy-connection"
        ) {
            continue;
        }
        let k_lit = serde_json::to_string(&h.name).unwrap_or_else(|_| "\"\"".into());
        let v_lit = serde_json::to_string(&h.value).unwrap_or_else(|_| "\"\"".into());
        headers_lines.push(format!("    {k_lit}: {v_lit},"));
    }
    let url_lit = serde_json::to_string(&flow.url).unwrap_or_else(|_| "\"\"".into());
    let method_lit = serde_json::to_string(&flow.method).unwrap_or_else(|_| "\"GET\"".into());
    let (text, _) = body_to_text_or_base64(&flow.request_body, &flow.request_headers);
    let mut out = String::from("import requests\n\n");
    out.push_str(&format!("url = {url_lit}\n"));
    out.push_str("headers = {\n");
    for line in headers_lines {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("}\n");
    if let Some(body) = text.filter(|b| !b.is_empty()) {
        let data_lit = serde_json::to_string(&body).unwrap_or_else(|_| "\"\"".into());
        out.push_str(&format!("data = {data_lit}\n"));
        out.push_str(&format!(
            "resp = requests.request({method_lit}, url, headers=headers, data=data)\n"
        ));
    } else {
        out.push_str(&format!(
            "resp = requests.request({method_lit}, url, headers=headers)\n"
        ));
    }
    out.push_str("print(resp.status_code, resp.text)\n");
    out
}

fn shell_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("'\\''"),
            '\0' | '\r' => {}
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

// --- HAR 1.2 export & import ---

pub fn export_har(flows: &[Flow]) -> Value {
    let entries: Vec<Value> = flows
        .iter()
        .map(|f| {
            let (req_text, _) = body_to_text_or_base64(&f.request_body, &f.request_headers);
            let (res_text, res_b64) = body_to_text_or_base64(&f.response_body, &f.response_headers);
            let req_headers: Vec<Value> = f
                .request_headers
                .iter()
                .map(|h| json!({"name": h.name, "value": h.value}))
                .collect();
            let res_headers: Vec<Value> = f
                .response_headers
                .iter()
                .map(|h| json!({"name": h.name, "value": h.value}))
                .collect();

            let mut content = json!({
                "size": f.response_size,
                "mimeType": f.content_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
            });
            if let Some(t) = res_text {
                content["text"] = Value::String(t);
            } else if let Some(b64) = res_b64 {
                content["text"] = Value::String(b64);
                content["encoding"] = Value::String("base64".into());
            }

            let mut request = json!({
                "method": f.method,
                "url": f.url,
                "httpVersion": f.http_version,
                "cookies": [],
                "headers": req_headers,
                "queryString": [],
                "headersSize": -1,
                "bodySize": f.request_size,
            });
            if let Some(rt) = req_text {
                request["postData"] = json!({
                    "mimeType": Flow::get_header(&f.request_headers, "content-type").unwrap_or("text/plain"),
                    "text": rt,
                });
            }

            json!({
                "startedDateTime": f.timing.started_at.to_rfc3339(),
                "time": f.timing.total_ms.unwrap_or(0),
                "request": request,
                "response": {
                    "status": f.status.unwrap_or(0),
                    "statusText": f.reason.clone().unwrap_or_default(),
                    "httpVersion": f.http_version,
                    "cookies": [],
                    "headers": res_headers,
                    "content": content,
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": f.response_size,
                },
                "cache": {},
                "timings": {
                    "dns": f.timing.dns_ms.map(|v| v as i64).unwrap_or(-1),
                    "connect": f.timing.connect_ms.map(|v| v as i64).unwrap_or(-1),
                    "ssl": f.timing.tls_ms.map(|v| v as i64).unwrap_or(-1),
                    "send": 0,
                    "wait": f.timing.ttfb_ms.map(|v| v as i64).unwrap_or(0),
                    "receive": f.timing.total_ms.unwrap_or(0).saturating_sub(f.timing.ttfb_ms.unwrap_or(0)) as i64,
                }
            })
        })
        .collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "Vitro",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "entries": entries,
        }
    })
}

pub fn import_har(har: &Value, next_id: impl Fn() -> u64) -> Result<Vec<Flow>> {
    let entries = har
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
        .context("invalid HAR 1.2 document: missing log.entries")?;

    let mut flows = Vec::with_capacity(entries.len());
    for entry in entries {
        let req = entry.get("request").context("HAR entry missing request")?;
        let res = entry
            .get("response")
            .context("HAR entry missing response")?;
        let url_str = req
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("http://unknown/");
        let parsed_url = url::Url::parse(url_str).ok();
        let scheme = parsed_url
            .as_ref()
            .map(|u| u.scheme().to_string())
            .unwrap_or_else(|| "http".into());
        let host = parsed_url
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("unknown")
            .to_string();
        let port = parsed_url
            .as_ref()
            .and_then(|u| u.port_or_known_default())
            .unwrap_or(80);
        let path = parsed_url
            .as_ref()
            .map(|u| match u.query() {
                Some(q) => format!("{}?{}", u.path(), q),
                None => u.path().to_string(),
            })
            .unwrap_or_else(|| "/".into());

        let request_headers = parse_har_headers(req.get("headers"));
        let response_headers = parse_har_headers(res.get("headers"));
        let request_body = req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(|t| t.as_str())
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();

        let response_body = if let Some(content) = res.get("content") {
            let text = content.get("text").and_then(|t| t.as_str()).unwrap_or("");
            if content.get("encoding").and_then(|e| e.as_str()) == Some("base64") {
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .unwrap_or_default()
            } else {
                text.as_bytes().to_vec()
            }
        } else {
            Vec::new()
        };

        let started_at = entry
            .get("startedDateTime")
            .and_then(|s| s.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);
        let total_ms = entry
            .get("time")
            .and_then(|v| v.as_f64())
            .map(|v| v.max(0.0) as u64);
        let status = res.get("status").and_then(|v| v.as_u64()).map(|v| v as u16);
        let content_type =
            Flow::get_header(&response_headers, "content-type").map(|s| s.to_string());

        let mut flow = Flow {
            id: next_id(),
            kind: if scheme == "https" {
                FlowKind::Https
            } else {
                FlowKind::Http
            },
            state: FlowState::Completed,
            method: req
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET")
                .to_string(),
            scheme,
            host,
            port,
            path,
            url: url_str.to_string(),
            http_version: req
                .get("httpVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("HTTP/1.1")
                .to_string(),
            request_size: request_body.len(),
            request_headers,
            request_body,
            request_body_evicted: false,
            status,
            reason: res
                .get("statusText")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            response_size: response_body.len(),
            response_headers,
            response_body,
            response_body_evicted: false,
            content_type,
            timing: HttpTiming {
                started_at,
                total_ms,
                ..Default::default()
            },
            error: None,
            matched_rules: Vec::new(),
            ws_frames: Vec::new(),
            llm: None,
            mcp: None,
            graphql: None,
            jwts: Vec::new(),
            grpc_decoded: None,
            tags: vec!["har-import".into()],
        };
        flow.jwts = extract_jwts(&flow.request_headers);
        flow.graphql = parse_graphql(
            Flow::get_header(&flow.request_headers, "content-type"),
            &flow.request_body,
        );
        crate::llm::analyze_flow(&mut flow);
        flows.push(flow);
    }

    Ok(flows)
}

fn parse_har_headers(v: Option<&Value>) -> Vec<HeaderEntry> {
    v.and_then(|arr| arr.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    Some(HeaderEntry {
                        name: item.get("name")?.as_str()?.to_string(),
                        value: item.get("value")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn decompresses_gzip_deflate_and_brotli() {
        let orig = b"{\"hello\":\"vitro-compression-test\",\"n\":12345}";

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(orig).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(decode_body_bytes(&gz_bytes, Some("gzip")), orig);

        let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
        def.write_all(orig).unwrap();
        let def_bytes = def.finish().unwrap();
        assert_eq!(decode_body_bytes(&def_bytes, Some("deflate")), orig);

        let mut br_bytes = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
            writer.write_all(orig).unwrap();
        }
        assert_eq!(decode_body_bytes(&br_bytes, Some("br")), orig);

        // Corrupted payload falls back gracefully to raw bytes without panicking
        assert_eq!(decode_body_bytes(b"not-gzip", Some("gzip")), b"not-gzip");
    }

    #[test]
    fn jwt_extractor_handles_valid_expired_and_invalid_tokens() {
        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let pay_exp =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"sub":"u1","exp":1000}"#);
        let pay_future = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"u2","exp":4102444800}"#);

        let jwts = extract_jwts(&[
            HeaderEntry {
                name: "authorization".into(),
                value: format!("Bearer {hdr}.{pay_exp}.sig1"),
            },
            HeaderEntry {
                name: "x-id-token".into(),
                value: format!("{hdr}.{pay_future}.sig2"),
            },
            HeaderEntry {
                name: "x-noise".into(),
                value: "not.a.jwt".into(),
            },
        ]);
        assert_eq!(jwts.len(), 2);
        assert_eq!(jwts[0].expired, Some(true));
        assert_eq!(jwts[1].expired, Some(false));
        assert_eq!(jwts[1].payload["sub"], "u2");
    }

    #[test]
    fn graphql_parses_json_and_raw_content_types() {
        let g1 = parse_graphql(
            Some("application/json"),
            br#"{"query":"mutation CreateItem { createItem { id } }","variables":{"x":1}}"#,
        )
        .unwrap();
        assert_eq!(g1.operation_name.as_deref(), Some("CreateItem"));
        assert_eq!(g1.variables.unwrap()["x"], 1);

        let g2 = parse_graphql(
            Some("application/graphql"),
            b"query FetchProfile { me { email } }",
        )
        .unwrap();
        assert_eq!(g2.operation_name.as_deref(), Some("FetchProfile"));

        assert!(parse_graphql(Some("application/json"), br#"{"query":"not graphql"}"#).is_none());
    }

    #[test]
    fn grpc_and_nested_protobuf_wire_decoding() {
        // Nested message: field 1 = "inner" (0x0a 0x05 "inner")
        let inner = [0x0a, 0x05, b'i', b'n', b'n', b'e', b'r'];
        // Outer: field 1 = nested (length 7), field 2 repeated varints 10 & 20
        let mut outer = vec![0x0a, inner.len() as u8];
        outer.extend_from_slice(&inner);
        outer.extend_from_slice(&[0x10, 10, 0x10, 20]);

        let raw = decode_grpc_or_protobuf(Some("application/x-protobuf"), &outer).unwrap();
        assert_eq!(raw["protocol"], "protobuf");
        assert_eq!(raw["fields"]["field_1"]["field_1"], "inner");
        assert_eq!(raw["fields"]["field_2"], json!([10, 20]));

        // Gzip-compressed gRPC frame
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&outer).unwrap();
        let gz_outer = gz.finish().unwrap();
        let mut frame = vec![1u8];
        frame.extend_from_slice(&(gz_outer.len() as u32).to_be_bytes());
        frame.extend_from_slice(&gz_outer);
        let grpc = decode_grpc_or_protobuf(Some("application/grpc"), &frame).unwrap();
        assert_eq!(grpc["frames"][0]["compressed"], true);
        assert_eq!(grpc["frames"][0]["fields"]["field_2"], json!([10, 20]));
    }

    #[test]
    fn curl_escapes_single_quotes_and_untrusted_method_safely() {
        assert_eq!(shell_escape("it's ok"), "it'\\''s ok");
        assert_eq!(shell_escape("a\r\nb\0c"), "a bc");

        // Multi-byte UTF-8 crossing byte index 512 must never panic in looks_binary
        let cyrillic = "Привет, мир! ".repeat(80);
        assert!(cyrillic.len() > 600);
        assert!(!looks_binary(&cyrillic));

        // Malicious protobuf length varint (u64::MAX) must never overflow or panic
        let evil_pb = [
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00,
        ];
        assert!(decode_grpc_or_protobuf(Some("application/protobuf"), &evil_pb).is_none());

        // RFC 1950 zlib-wrapped deflate decompresses cleanly
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(b"{\"zlib\":true}").unwrap();
        let zbytes = zlib.finish().unwrap();
        assert_eq!(
            decode_body_bytes(&zbytes, Some("deflate")),
            b"{\"zlib\":true}"
        );
    }
}
