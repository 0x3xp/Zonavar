use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::execute;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::Terminal;

use super::fingerprint::Status;
use super::scan::ScanResult;

#[derive(Clone)]
pub struct TuiState {
    pub results: Vec<ScanResult>,
    pub total_targets: usize,
    pub scanned: usize,
    pub phase: String,
    pub start_time: Instant,
    pub domains_enumerated: usize,
    pub subdomains_found: usize,
    pub finished: bool,
    pub enum_sources: Vec<(String, usize)>,
}

impl TuiState {
    pub fn new() -> Self {
        Self {
            results: Vec::new(),
            total_targets: 0,
            scanned: 0,
            phase: "Initializing".to_string(),
            start_time: Instant::now(),
            domains_enumerated: 0,
            subdomains_found: 0,
            finished: false,
            enum_sources: Vec::new(),
        }
    }
}

pub type SharedState = Arc<Mutex<TuiState>>;

pub fn new_shared_state() -> SharedState {
    Arc::new(Mutex::new(TuiState::new()))
}

struct App {
    state: SharedState,
    tab_index: usize,
    scroll_offset: usize,
    filter: Filter,
    should_quit: bool,
}

#[derive(PartialEq)]
enum Filter {
    All,
    FindingsOnly,
    TlsIssues,
    Dangling,
}

impl App {
    fn new(state: SharedState) -> Self {
        Self {
            state,
            tab_index: 0,
            scroll_offset: 0,
            filter: Filter::All,
            should_quit: false,
        }
    }

    fn filtered_results(&self, results: &[ScanResult]) -> Vec<ScanResult> {
        results
            .iter()
            .filter(|r| match self.filter {
                Filter::All => true,
                Filter::FindingsOnly => r.finding.is_some(),
                Filter::TlsIssues => {
                    r.tls.cert_expired || r.tls.cert_mismatch || r.tls.cert_self_signed
                }
                Filter::Dangling => {
                    r.dns_summary.contains("dangling") || r.dns_summary.contains("NXDOMAIN")
                }
            })
            .cloned()
            .collect()
    }
}

pub fn run_blocking(state: SharedState) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(state);

    let result = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    loop {
        terminal.draw(|f| draw(f, app))?;

        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    handle_key(app, key.code);
                }
            }
        }

        if app.should_quit {
            break;
        }
    }
    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Char('q') | KeyCode::Esc => {
            app.should_quit = true;
        }
        KeyCode::Tab | KeyCode::Right => {
            app.tab_index = (app.tab_index + 1) % 3;
            app.scroll_offset = 0;
        }
        KeyCode::BackTab | KeyCode::Left => {
            app.tab_index = if app.tab_index == 0 {
                2
            } else {
                app.tab_index - 1
            };
            app.scroll_offset = 0;
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.scroll_offset = app.scroll_offset.saturating_add(1);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.scroll_offset = app.scroll_offset.saturating_sub(1);
        }
        KeyCode::Char('1') => {
            app.filter = Filter::All;
            app.scroll_offset = 0;
        }
        KeyCode::Char('2') => {
            app.filter = Filter::FindingsOnly;
            app.scroll_offset = 0;
        }
        KeyCode::Char('3') => {
            app.filter = Filter::TlsIssues;
            app.scroll_offset = 0;
        }
        KeyCode::Char('4') => {
            app.filter = Filter::Dangling;
            app.scroll_offset = 0;
        }
        KeyCode::Home | KeyCode::Char('g') => app.scroll_offset = 0,
        KeyCode::End | KeyCode::Char('G') => {
            let st = app.state.lock().unwrap();
            app.scroll_offset = st.results.len().saturating_sub(1);
        }
        KeyCode::PageDown => {
            app.scroll_offset = app.scroll_offset.saturating_add(20);
        }
        KeyCode::PageUp => {
            app.scroll_offset = app.scroll_offset.saturating_sub(20);
        }
        _ => {}
    }
}

fn draw(f: &mut ratatui::Frame, app: &App) {
    let st = app.state.lock().unwrap();
    let size = f.area();

    if size.height < 10 || size.width < 40 {
        let msg = Paragraph::new("Terminal too small. Resize to at least 40x10.")
            .style(Style::default().fg(Color::Red));
        f.render_widget(msg, size);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Length(3), // tabs
            Constraint::Min(6),   // content
            Constraint::Length(3), // progress
            Constraint::Length(1), // help
        ])
        .split(size);

    draw_header(f, chunks[0], &st);
    draw_tabs(f, chunks[1], app.tab_index);

    let results = st.results.clone();
    let finished = st.finished;
    let phase = st.phase.clone();
    let scanned = st.scanned;
    let total = st.total_targets;
    let elapsed = st.start_time.elapsed();
    let domains_enum = st.domains_enumerated;
    let subs_found = st.subdomains_found;
    let enum_sources = st.enum_sources.clone();
    drop(st);

    let filtered = app.filtered_results(&results);

    match app.tab_index {
        0 => draw_results_table(f, chunks[2], &filtered, app.scroll_offset),
        1 => draw_tls_view(f, chunks[2], &filtered, app.scroll_offset),
        2 => draw_stats_view(f, chunks[2], &results, &enum_sources),
        _ => {}
    }

    draw_progress(
        f,
        chunks[3],
        finished,
        &phase,
        scanned,
        total,
        elapsed,
        domains_enum,
        subs_found,
    );
    draw_help(f, chunks[4], &app.filter, finished);
}

fn draw_header(f: &mut ratatui::Frame, area: Rect, _st: &TuiState) {
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " Z O N A V A R ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" // ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            "Advanced Subdomain Takeover Framework",
            Style::default().fg(Color::DarkGray),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(60, 60, 80))),
    );
    f.render_widget(header, area);
}

fn draw_tabs(f: &mut ratatui::Frame, area: Rect, selected: usize) {
    let titles = vec![" Results ", " TLS Analysis ", " Statistics "];
    let tabs = Tabs::new(titles)
        .select(selected)
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider("|")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Rgb(60, 60, 80))),
        );
    f.render_widget(tabs, area);
}

fn status_color(status: &Status) -> Color {
    match status {
        Status::Likely => Color::Red,
        Status::Potential => Color::Yellow,
        Status::NeedsHttpCheck => Color::Magenta,
        Status::NotConfirmed => Color::DarkGray,
    }
}

fn draw_results_table(
    f: &mut ratatui::Frame,
    area: Rect,
    results: &[ScanResult],
    offset: usize,
) {
    let header = Row::new(vec![
        Cell::from(" Subdomain")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Status")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Service")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("CNAME Target")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("TLS")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    ])
    .height(1);

    let visible_height = area.height.saturating_sub(4) as usize;
    let max_offset = results.len().saturating_sub(visible_height);
    let offset = offset.min(max_offset);

    let rows: Vec<Row> = results
        .iter()
        .skip(offset)
        .take(visible_height)
        .map(|r| {
            let (status_text, scolor) = match &r.finding {
                Some(f) => (crate::label(&f.status).to_string(), status_color(&f.status)),
                None => {
                    if r.dns_summary.contains("dangling") {
                        ("DANGLING".into(), Color::Yellow)
                    } else if r.dns_summary.contains("NXDOMAIN") {
                        ("NXDOMAIN".into(), Color::DarkGray)
                    } else {
                        ("CLEAN".into(), Color::Green)
                    }
                }
            };

            let service = r
                .finding
                .as_ref()
                .map(|f| f.service.as_str())
                .unwrap_or("-");

            let target = r
                .finding
                .as_ref()
                .map(|f| f.target.as_str())
                .unwrap_or_else(|| r.cname_chain.last().map(|s| s.as_str()).unwrap_or("-"));

            let (tls_text, tls_color) = if r.tls.cert_expired {
                ("EXPIRED", Color::Red)
            } else if r.tls.cert_mismatch {
                ("MISMATCH", Color::Red)
            } else if r.tls.cert_self_signed {
                ("SELF-SIGN", Color::Yellow)
            } else if r.tls.has_tls {
                ("OK", Color::Green)
            } else {
                ("-", Color::DarkGray)
            };

            Row::new(vec![
                Cell::from(format!(" {}", safe_truncate(&r.subdomain, 34)))
                    .style(Style::default().fg(Color::White)),
                Cell::from(status_text).style(Style::default().fg(scolor)),
                Cell::from(safe_truncate(service, 18))
                    .style(Style::default().fg(Color::Magenta)),
                Cell::from(safe_truncate(target, 28))
                    .style(Style::default().fg(Color::DarkGray)),
                Cell::from(tls_text).style(Style::default().fg(tls_color)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(28),
            Constraint::Length(12),
            Constraint::Length(20),
            Constraint::Percentage(28),
            Constraint::Length(10),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(60, 60, 80)))
            .title(format!(" Results ({}) ", results.len())),
    );

    f.render_widget(table, area);
}

fn draw_tls_view(
    f: &mut ratatui::Frame,
    area: Rect,
    results: &[ScanResult],
    offset: usize,
) {
    let tls_results: Vec<&ScanResult> = results.iter().filter(|r| r.tls.has_tls).collect();

    let header = Row::new(vec![
        Cell::from(" Subdomain")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Subject")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Issuer")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Expires")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Cell::from("Issues")
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    ])
    .height(1);

    let visible_height = area.height.saturating_sub(4) as usize;
    let max_offset = tls_results.len().saturating_sub(visible_height);
    let offset = offset.min(max_offset);

    let rows: Vec<Row> = tls_results
        .iter()
        .skip(offset)
        .take(visible_height)
        .map(|r| {
            let subject = r.tls.cert_subject.as_deref().unwrap_or("-");
            let issuer = r.tls.cert_issuer.as_deref().unwrap_or("-");
            let expires = r.tls.cert_not_after.as_deref().unwrap_or("-");

            let mut issues = Vec::new();
            if r.tls.cert_expired {
                issues.push("EXPIRED");
            }
            if r.tls.cert_mismatch {
                issues.push("MISMATCH");
            }
            if r.tls.cert_self_signed {
                issues.push("SELF-SIGNED");
            }
            let issues_text = if issues.is_empty() {
                "OK".to_string()
            } else {
                issues.join(", ")
            };

            let issue_color = if !issues.is_empty() {
                Color::Red
            } else {
                Color::Green
            };

            Row::new(vec![
                Cell::from(format!(" {}", safe_truncate(&r.subdomain, 28)))
                    .style(Style::default().fg(Color::White)),
                Cell::from(safe_truncate(subject, 22))
                    .style(Style::default().fg(Color::DarkGray)),
                Cell::from(safe_truncate(issuer, 18))
                    .style(Style::default().fg(Color::DarkGray)),
                Cell::from(safe_truncate(expires, 18))
                    .style(Style::default().fg(Color::DarkGray)),
                Cell::from(issues_text).style(Style::default().fg(issue_color)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(24),
            Constraint::Percentage(20),
            Constraint::Percentage(18),
            Constraint::Percentage(18),
            Constraint::Length(14),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Rgb(60, 60, 80)))
            .title(format!(" TLS Certificates ({}) ", tls_results.len())),
    );

    f.render_widget(table, area);
}

fn draw_stats_view(
    f: &mut ratatui::Frame,
    area: Rect,
    results: &[ScanResult],
    enum_sources: &[(String, usize)],
) {
    let total = results.len();
    let findings = results.iter().filter(|r| r.finding.is_some()).count();
    let likely = results
        .iter()
        .filter(|r| matches!(&r.finding, Some(f) if f.status == Status::Likely))
        .count();
    let potential = results
        .iter()
        .filter(|r| matches!(&r.finding, Some(f) if f.status == Status::Potential))
        .count();
    let dangling = results
        .iter()
        .filter(|r| r.dns_summary.contains("dangling"))
        .count();
    let nxdomain = results
        .iter()
        .filter(|r| r.dns_summary.contains("NXDOMAIN"))
        .count();
    let tls_total = results.iter().filter(|r| r.tls.has_tls).count();
    let tls_expired = results.iter().filter(|r| r.tls.cert_expired).count();
    let tls_mismatch = results.iter().filter(|r| r.tls.cert_mismatch).count();
    let tls_self_signed = results.iter().filter(|r| r.tls.cert_self_signed).count();

    let stat = |label: &str, val: usize, color: Color| -> Line<'static> {
        Line::from(vec![
            Span::styled(
                format!("    {label:<22}"),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                format!("{val}"),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
        ])
    };

    let section = |title: &str, color: Color| -> Line<'static> {
        Line::from(vec![Span::styled(
            format!("  {title}"),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )])
    };

    let mut lines = vec![
        Line::from(""),
        section("Scan Summary", Color::Cyan),
        Line::from(""),
        stat("Total scanned:", total, Color::White),
        stat(
            "Total findings:",
            findings,
            if findings > 0 {
                Color::Red
            } else {
                Color::Green
            },
        ),
        Line::from(""),
        section("Takeover Risk", Color::Yellow),
        Line::from(""),
        stat("LIKELY:", likely, Color::Red),
        stat("POTENTIAL:", potential, Color::Yellow),
        stat("Dangling CNAME:", dangling, Color::Yellow),
        stat("NXDOMAIN:", nxdomain, Color::DarkGray),
        Line::from(""),
        section("TLS Analysis", Color::Magenta),
        Line::from(""),
        stat("Certificates:", tls_total, Color::White),
        stat(
            "Expired:",
            tls_expired,
            if tls_expired > 0 {
                Color::Red
            } else {
                Color::Green
            },
        ),
        stat(
            "Mismatched:",
            tls_mismatch,
            if tls_mismatch > 0 {
                Color::Red
            } else {
                Color::Green
            },
        ),
        stat(
            "Self-signed:",
            tls_self_signed,
            if tls_self_signed > 0 {
                Color::Yellow
            } else {
                Color::Green
            },
        ),
    ];

    if !enum_sources.is_empty() {
        lines.push(Line::from(""));
        lines.push(section("Enumeration Sources", Color::Rgb(100, 200, 255)));
        lines.push(Line::from(""));
        for (name, count) in enum_sources {
            lines.push(stat(
                &format!("{name}:"),
                *count,
                Color::White,
            ));
        }
    }

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Rgb(60, 60, 80)))
                .title(" Statistics "),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(paragraph, area);
}

fn draw_progress(
    f: &mut ratatui::Frame,
    area: Rect,
    finished: bool,
    phase: &str,
    scanned: usize,
    total: usize,
    elapsed: Duration,
    domains_enum: usize,
    subs_found: usize,
) {
    let elapsed_str = format!("{}m {:02}s", elapsed.as_secs() / 60, elapsed.as_secs() % 60);

    let ratio = if total > 0 {
        (scanned as f64 / total as f64).min(1.0)
    } else {
        0.0
    };

    let label = if finished {
        format!(
            " Done: {scanned}/{total} in {elapsed_str}"
        )
    } else if phase == "Enumerating" {
        format!(
            " {phase} | Domains: {domains_enum} | Subdomains found: {subs_found} | {elapsed_str}"
        )
    } else {
        format!(
            " {phase}: {scanned}/{total} | {elapsed_str}"
        )
    };

    let color = if finished {
        Color::Green
    } else {
        Color::Cyan
    };

    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Rgb(60, 60, 80))),
        )
        .gauge_style(Style::default().fg(color).bg(Color::Rgb(20, 20, 30)))
        .ratio(ratio)
        .label(label);

    f.render_widget(gauge, area);
}

fn draw_help(f: &mut ratatui::Frame, area: Rect, filter: &Filter, finished: bool) {
    let filter_name = match filter {
        Filter::All => "All",
        Filter::FindingsOnly => "Findings",
        Filter::TlsIssues => "TLS",
        Filter::Dangling => "Dangling",
    };

    let status = if finished {
        Span::styled(" DONE ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(" SCANNING ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
    };

    let help = Line::from(vec![
        status,
        Span::styled(" Tab", Style::default().fg(Color::Cyan)),
        Span::styled("/", Style::default().fg(Color::DarkGray)),
        Span::styled("Arrow", Style::default().fg(Color::Cyan)),
        Span::styled(":view ", Style::default().fg(Color::DarkGray)),
        Span::styled("j/k", Style::default().fg(Color::Cyan)),
        Span::styled(":scroll ", Style::default().fg(Color::DarkGray)),
        Span::styled("1-4", Style::default().fg(Color::Cyan)),
        Span::styled(":filter", Style::default().fg(Color::DarkGray)),
        Span::styled(format!("({filter_name}) "), Style::default().fg(Color::Yellow)),
        Span::styled("PgUp/Dn", Style::default().fg(Color::Cyan)),
        Span::styled(":page ", Style::default().fg(Color::DarkGray)),
        Span::styled("q", Style::default().fg(Color::Red)),
        Span::styled(":quit", Style::default().fg(Color::DarkGray)),
    ]);

    f.render_widget(Paragraph::new(help), area);
}

fn safe_truncate(s: &str, max: usize) -> String {
    if max <= 3 {
        return s.chars().take(max).collect();
    }
    let char_count = s.chars().count();
    if char_count <= max {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max - 3).collect();
        format!("{truncated}...")
    }
}
