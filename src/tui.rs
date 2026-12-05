use crate::decoders::build_flow_detail;
use crate::model::{FlowKind, FlowState, FlowSummary};
use crate::proxy::{execute_composed_request, ProxyContext};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs, Wrap};
use ratatui::Terminal;
use std::io;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetailTab {
    Overview,
    Request,
    Response,
    LlmMcp,
}

impl DetailTab {
    fn index(self) -> usize {
        match self {
            DetailTab::Overview => 0,
            DetailTab::Request => 1,
            DetailTab::Response => 2,
            DetailTab::LlmMcp => 3,
        }
    }
    fn next(self) -> Self {
        match self {
            DetailTab::Overview => DetailTab::Request,
            DetailTab::Request => DetailTab::Response,
            DetailTab::Response => DetailTab::LlmMcp,
            DetailTab::LlmMcp => DetailTab::Overview,
        }
    }
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen);
    }
}

pub async fn run_tui(ctx: Arc<ProxyContext>) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = tui_loop(&mut terminal, ctx).await;

    let _ = terminal.show_cursor();
    res
}

async fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let mut table_state = TableState::default();
    let mut tab = DetailTab::Overview;
    let mut filter = String::new();
    let mut editing_filter = false;
    let mut scroll_y: u16 = 0;
    let mut detail_cache: Option<((u64, DetailTab, FlowState, usize), String)> = None;

    loop {
        let flows = ctx.store.list_summaries(
            if filter.is_empty() {
                None
            } else {
                Some(&filter)
            },
            500,
            0,
        );
        let stats = ctx.store.stats(
            &ctx.proxy_addr,
            &ctx.ui_addr,
            &ctx.ca.ca_cert_path().to_string_lossy(),
            ctx.ca.spki_pin_base64(),
        );

        if flows.is_empty() {
            table_state.select(None);
        } else {
            let sel = table_state.selected().unwrap_or(0).min(flows.len() - 1);
            table_state.select(Some(sel));
        }

        let selected_summary = table_state.selected().and_then(|idx| flows.get(idx));
        let detail_text = match selected_summary {
            Some(s) => {
                let cache_key = (s.id, tab, s.state.clone(), s.response_size);
                if detail_cache.as_ref().map(|(k, _)| k) != Some(&cache_key) {
                    let rendered = ctx
                        .store
                        .get(s.id)
                        .map(|fl| render_detail_text(&fl, tab))
                        .unwrap_or_default();
                    detail_cache = Some((cache_key, rendered));
                }
                detail_cache
                    .as_ref()
                    .map(|(_, txt)| txt.as_str())
                    .unwrap_or("")
            }
            None => "No flow selected.\n\nRoute traffic via `vitro run -- <cmd>` or http://127.0.0.1:8080.",
        };

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(2),
                ])
                .split(f.area());

            // Top status bar
            let mem_mb = stats.body_memory_bytes as f64 / (1024.0 * 1024.0);
            let max_mb = stats.max_body_memory_bytes as f64 / (1024.0 * 1024.0);
            let header_line = Line::from(vec![
                Span::styled(
                    " VITRO ",
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  proxy {}  |  UI http://{}  |  flows {}  |  buf {:.1}/{:.0}MB  |  LLM {} (${:.4})  |  MCP {}  |  BP {}",
                    stats.proxy_addr,
                    stats.ui_addr,
                    stats.total_flows,
                    mem_mb,
                    max_mb,
                    stats.llm_requests,
                    stats.llm_total_cost_usd,
                    stats.mcp_requests,
                    stats.pending_breakpoints
                )),
            ]);
            let header = Paragraph::new(header_line)
                .block(Block::default().borders(Borders::ALL).title("Status"));
            f.render_widget(header, chunks[0]);

            // Main split: left flow list, right inspector
            let panes = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
                .split(chunks[1]);

            let rows: Vec<Row> = flows.iter().map(flow_to_row).collect();
            let list_title = if editing_filter {
                format!("Flows [/{filter}_]")
            } else if !filter.is_empty() {
                format!("Flows [filter: {filter}]")
            } else {
                "Flows".into()
            };
            let table = Table::new(
                rows,
                [
                    Constraint::Length(5),
                    Constraint::Length(7),
                    Constraint::Length(5),
                    Constraint::Length(6),
                    Constraint::Min(18),
                    Constraint::Length(7),
                ],
            )
            .header(
                Row::new(vec!["#", "Method", "Code", "Type", "Host / Path", "Time"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title(list_title))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(table, panes[0], &mut table_state);

            // Right inspector
            let right_chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Min(4)])
                .split(panes[1]);

            let tabs = Tabs::new(vec!["Overview", "Request", "Response", "LLM / MCP"])
                .select(tab.index())
                .block(Block::default().borders(Borders::ALL).title("Inspector"))
                .highlight_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                );
            f.render_widget(tabs, right_chunks[0]);

            let inspector = Paragraph::new(detail_text)
                .block(Block::default().borders(Borders::ALL))
                .wrap(Wrap { trim: false })
                .scroll((scroll_y, 0));
            f.render_widget(inspector, right_chunks[1]);

            // Footer keybindings
            let keys = if editing_filter {
                "Filter mode: type query (e.g. `is:llm status:5xx host:api`) | Enter apply | Esc cancel"
            } else {
                "j/k move | g/G top/end | Tab switch pane | J/K scroll detail | / filter | r replay | x clear | q quit"
            };
            let footer = Paragraph::new(keys).style(Style::default().fg(Color::Gray));
            f.render_widget(footer, chunks[2]);
        })?;

        let next_ev = tokio::task::spawn_blocking(|| -> io::Result<Option<Event>> {
            if event::poll(Duration::from_millis(80))? {
                Ok(Some(event::read()?))
            } else {
                Ok(None)
            }
        })
        .await??;

        if let Some(Event::Key(key)) = next_ev {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                break;
            }
            if editing_filter {
                match key.code {
                    KeyCode::Enter | KeyCode::Esc => editing_filter = false,
                    KeyCode::Backspace => {
                        filter.pop();
                    }
                    KeyCode::Char(c) => filter.push(c),
                    _ => {}
                }
                continue;
            }

            match key.code {
                KeyCode::Char('q') => break,
                KeyCode::Char('/') => editing_filter = true,
                KeyCode::Tab => {
                    tab = tab.next();
                    scroll_y = 0;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    if !flows.is_empty() {
                        let next = (table_state.selected().unwrap_or(0) + 1).min(flows.len() - 1);
                        table_state.select(Some(next));
                        scroll_y = 0;
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if !flows.is_empty() {
                        let prev = table_state.selected().unwrap_or(0).saturating_sub(1);
                        table_state.select(Some(prev));
                        scroll_y = 0;
                    }
                }
                KeyCode::Char('g') => {
                    if !flows.is_empty() {
                        table_state.select(Some(0));
                        scroll_y = 0;
                    }
                }
                KeyCode::Char('G') => {
                    if !flows.is_empty() {
                        table_state.select(Some(flows.len() - 1));
                        scroll_y = 0;
                    }
                }
                KeyCode::Char('J') | KeyCode::PageDown => {
                    scroll_y = scroll_y.saturating_add(5);
                }
                KeyCode::Char('K') | KeyCode::PageUp => {
                    scroll_y = scroll_y.saturating_sub(5);
                }
                KeyCode::Char('x') => {
                    ctx.store.clear();
                    table_state.select(None);
                    detail_cache = None;
                }
                KeyCode::Char('r') => {
                    if let Some(id) = selected_summary.map(|s| s.id) {
                        if let Some(fl) = ctx.store.get(id) {
                            let c = Arc::clone(&ctx);
                            tokio::spawn(async move {
                                let _ = execute_composed_request(
                                    &c,
                                    &fl.method,
                                    &fl.url,
                                    fl.request_headers,
                                    fl.request_body,
                                    "replay",
                                )
                                .await;
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn flow_to_row(s: &FlowSummary) -> Row<'static> {
    let code_str = match (s.status, &s.state) {
        (Some(c), _) => c.to_string(),
        (None, FlowState::Paused) => "HOLD".into(),
        (None, FlowState::Error) => "ERR".into(),
        _ => "...".into(),
    };
    let status_color = match s.status {
        Some(200..=299) => Color::Green,
        Some(300..=399) => Color::Cyan,
        Some(400..=499) => Color::Yellow,
        Some(500..=599) => Color::Red,
        _ if s.state == FlowState::Error => Color::Red,
        _ if s.state == FlowState::Paused => Color::Magenta,
        _ => Color::Gray,
    };
    let tag = match s.kind {
        FlowKind::Llm => "LLM",
        FlowKind::Mcp => "MCP",
        FlowKind::WebSocket => "WS",
        FlowKind::Grpc => "gRPC",
        FlowKind::Sse => "SSE",
        _ if s.state == FlowState::Mocked => "MOCK",
        _ if s.state == FlowState::Blocked => "BLK",
        _ => "HTTP",
    };
    let time_str = s
        .total_ms
        .map(|m| format!("{m}ms"))
        .unwrap_or_else(|| "-".into());
    let target = format!("{}{}", s.host, s.path);

    Row::new(vec![
        Cell::from(s.id.to_string()),
        Cell::from(s.method.clone()),
        Cell::from(code_str).style(Style::default().fg(status_color)),
        Cell::from(tag),
        Cell::from(target),
        Cell::from(time_str),
    ])
}

fn render_detail_text(flow: &crate::model::Flow, tab: DetailTab) -> String {
    let detail = build_flow_detail(flow);
    match tab {
        DetailTab::Overview => {
            let mut s = format!(
                "URL:     {}\nMethod:  {} ({})\nStatus:  {} {:?}\nState:   {:?}\nRules:   {}\n\nTiming:\n  Connect: {:?} ms\n  TLS:     {:?} ms\n  TTFB:    {:?} ms\n  Total:   {:?} ms\n\nSizes:   req {} B / res {} B\n",
                detail.url,
                detail.method,
                detail.http_version,
                detail.status.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
                detail.reason.unwrap_or_default(),
                detail.state,
                if detail.matched_rules.is_empty() { "-".into() } else { detail.matched_rules.join(", ") },
                detail.timing.connect_ms,
                detail.timing.tls_ms,
                detail.timing.ttfb_ms,
                detail.timing.total_ms,
                detail.request_size,
                detail.response_size,
            );
            if let Some(err) = detail.error {
                s.push_str(&format!("\nError: {err}\n"));
            }
            if !detail.jwts.is_empty() {
                s.push_str("\nDecoded JWTs:\n");
                for j in detail.jwts {
                    s.push_str(&format!(
                        "  [{}] expired={:?}\n  {}\n",
                        j.header_name,
                        j.expired,
                        serde_json::to_string_pretty(&j.payload).unwrap_or_default()
                    ));
                }
            }
            s
        }
        DetailTab::Request => {
            let mut s = String::from("--- Request Headers ---\n");
            for h in &detail.request_headers {
                s.push_str(&format!("{}: {}\n", h.name, h.value));
            }
            s.push_str("\n--- Request Body ---\n");
            if let Some(t) = detail.request_body_text {
                s.push_str(&pretty_if_json(&t));
            } else if detail.request_body_evicted {
                s.push_str("[evicted to preserve memory budget]");
            } else {
                s.push_str("[empty]");
            }
            s
        }
        DetailTab::Response => {
            let mut s = String::from("--- Response Headers ---\n");
            for h in &detail.response_headers {
                s.push_str(&format!("{}: {}\n", h.name, h.value));
            }
            s.push_str("\n--- Response Body ---\n");
            if let Some(t) = detail.response_body_text {
                s.push_str(&pretty_if_json(&t));
            } else if detail.response_body_evicted {
                s.push_str("[evicted to preserve memory budget]");
            } else if detail.response_body_base64.is_some() {
                s.push_str("[binary payload]");
            } else {
                s.push_str("[empty]");
            }
            s
        }
        DetailTab::LlmMcp => {
            let mut s = String::new();
            if let Some(llm) = detail.llm {
                s.push_str(&format!(
                    "Provider: {}\nModel:    {}\nStream:   {}\nTokens:   in {:?} / out {:?} / cache {:?}\nCost:     ${:.6}\nTTFT:     {:?} ms | Speed: {:.1} tok/s\n\n",
                    llm.provider,
                    llm.model.unwrap_or_else(|| "-".into()),
                    llm.streaming,
                    llm.input_tokens,
                    llm.output_tokens,
                    llm.cache_read_tokens,
                    llm.estimated_cost_usd.unwrap_or(0.0),
                    llm.ttft_ms,
                    llm.tokens_per_sec.unwrap_or(0.0),
                ));
                if let Some(sys) = llm.system_prompt {
                    s.push_str(&format!("[SYSTEM]\n{sys}\n\n"));
                }
                for m in llm.messages {
                    s.push_str(&format!("[{}]\n{}\n\n", m.role.to_uppercase(), m.content));
                }
                if let Some(think) = llm.thinking_text {
                    s.push_str(&format!("[THINKING]\n{think}\n\n"));
                }
                if !llm.assistant_text.is_empty() {
                    s.push_str(&format!("[ASSISTANT]\n{}\n\n", llm.assistant_text));
                }
                if !llm.tool_calls.is_empty() {
                    s.push_str("[TOOL CALLS]\n");
                    for tc in llm.tool_calls {
                        s.push_str(&format!("  {}({})\n", tc.name, tc.arguments));
                    }
                }
            }
            if let Some(mcp) = detail.mcp {
                s.push_str(&format!(
                    "\nMCP ({}) method={:?} id={:?}\nParams:\n{}\nResult:\n{}\n",
                    mcp.transport,
                    mcp.method,
                    mcp.jsonrpc_id,
                    serde_json::to_string_pretty(&mcp.params).unwrap_or_default(),
                    serde_json::to_string_pretty(&mcp.result).unwrap_or_default(),
                ));
            }
            if !detail.ws_frames.is_empty() {
                s.push_str(&format!(
                    "\nWebSocket Frames ({}):\n",
                    detail.ws_frames.len()
                ));
                for fr in detail.ws_frames.iter().take(100) {
                    s.push_str(&format!(
                        "  {:?} [{}] {} B: {}\n",
                        fr.direction,
                        fr.opcode,
                        fr.size,
                        fr.payload_text.as_deref().unwrap_or("<binary>")
                    ));
                }
            }
            if s.is_empty() {
                s.push_str("No LLM, MCP, or WebSocket metadata detected on this flow.");
            }
            s
        }
    }
}

fn pretty_if_json(s: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| s.to_string())
    } else {
        s.to_string()
    }
}
