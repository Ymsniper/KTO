//! Terminal UI: a boot animation, a scanning screen, and the live dashboard.
//! All of it is optional; when stdout isn't a TTY (or with --no-tui) KTO falls
//! back to plain scrolling log output and none of this runs.

use std::io;
use std::time::Duration;

use ratatui::crossterm::event::{self, KeyCode, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Sparkline, Table};
use ratatui::{DefaultTerminal, Frame};

use crate::util::{self, fmt_mac, Level, Mac};

const GREEN: Color = Color::Rgb(0, 255, 120);
const DIM: Color = Color::Rgb(0, 150, 80);
const CYAN: Color = Color::Rgb(90, 220, 255);
const RED: Color = Color::Rgb(255, 70, 70);
const AMBER: Color = Color::Rgb(255, 190, 60);
const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Snapshot of live state handed to the renderer each frame.
pub struct Dash<'a> {
    pub version: &'a str,
    pub ssid: &'a str,
    pub bssid: String,
    pub channel: u8,
    pub band: &'a str,
    pub security: &'a str,
    pub vectors: &'a str,
    pub scan_only: bool,
    pub frames: u64,
    pub rate: &'a [u64],
    pub clients: &'a [(Mac, u64, u64)], // mac, bursts, seconds since last seen
    pub elapsed: u64,
    pub tick: usize,
}

/// Non-blocking check for a quit key (q, Esc, or Ctrl-C in raw mode).
pub fn quit_requested() -> bool {
    while event::poll(Duration::from_millis(0)).unwrap_or(false) {
        if let Ok(ev) = event::read() {
            if let Some(k) = ev.as_key_press_event() {
                match k.code {
                    KeyCode::Char('q') | KeyCode::Esc => return true,
                    KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                        return true
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

fn bg(frame: &mut Frame, area: Rect) {
    frame.render_widget(
        Block::default().style(Style::default().bg(Color::Black)),
        area,
    );
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn fmt_hms(s: u64) -> String {
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

fn grouped(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::new();
    for (i, c) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*c as char);
    }
    out
}

// --- Boot animation ---------------------------------------------------------

pub fn intro(term: &mut DefaultTerminal, ssid: &str) -> io::Result<()> {
    let art: Vec<&str> = crate::art::ART.lines().collect();
    let steps = [
        "raw packet socket .............. ok",
        "monitor-mode injection ......... ok",
        "802.11 frame forge ............. armed",
        "deauth / disassoc engine ....... ready",
        "csa + reassoc vectors .......... ready",
    ];
    let total = 28usize;
    for f in 0..=total {
        if quit_requested() {
            break;
        }
        let reveal = (art.len() * f / (total * 2 / 3).max(1)).min(art.len());
        let shown = (steps.len() * f / total).min(steps.len());
        term.draw(|frame| intro_frame(frame, &art, reveal, &steps[..shown], ssid, f))?;
        std::thread::sleep(Duration::from_millis(45));
    }
    Ok(())
}

fn intro_frame(
    frame: &mut Frame,
    art: &[&str],
    reveal: usize,
    steps: &[&str],
    ssid: &str,
    t: usize,
) {
    let area = frame.area();
    bg(frame, area);
    let rows = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(steps.len() as u16 + 2),
    ])
    .split(area);

    let title = if t.is_multiple_of(2) {
        "K T O   ///   KICK THEM OUT"
    } else {
        "K T O         KICK THEM OUT"
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            title,
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        )))
        .alignment(Alignment::Center),
        rows[0],
    );

    let skull: Vec<Line> = art
        .iter()
        .take(reveal)
        .map(|l| Line::from(Span::styled(*l, Style::default().fg(GREEN))))
        .collect();
    frame.render_widget(Paragraph::new(skull).alignment(Alignment::Center), rows[1]);

    let mut lines: Vec<Line> = steps
        .iter()
        .map(|s| {
            Line::from(vec![
                Span::styled("  > ", Style::default().fg(DIM)),
                Span::styled(*s, Style::default().fg(GREEN)),
            ])
        })
        .collect();
    lines.push(Line::from(vec![
        Span::styled("  > target: ", Style::default().fg(DIM)),
        Span::styled(
            ssid.to_string(),
            Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
    ]));
    frame.render_widget(Paragraph::new(lines), rows[2]);
}

// --- Scanning screen --------------------------------------------------------

pub fn scanning(
    term: &mut DefaultTerminal,
    ssid: &str,
    channel: u8,
    found: usize,
    tick: usize,
) -> io::Result<()> {
    term.draw(|frame| {
        let area = frame.area();
        bg(frame, area);
        let block = Block::bordered()
            .border_style(Style::default().fg(GREEN))
            .title(Span::styled(
                " SCANNING ",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            ));
        let lines = vec![
            Line::from(""),
            Line::from(vec![
                Span::styled(
                    format!("  {}  ", SPIN[tick % SPIN.len()]),
                    Style::default().fg(CYAN),
                ),
                Span::styled(format!("sweeping for '{ssid}'"), Style::default().fg(GREEN)),
            ]),
            Line::from(vec![
                Span::styled("     channel ", Style::default().fg(DIM)),
                Span::styled(format!("{channel:<4}"), Style::default().fg(CYAN)),
                Span::styled(format!("   APs found: {found}"), Style::default().fg(GREEN)),
            ]),
        ];
        frame.render_widget(Paragraph::new(lines).block(block), centered(area, 52, 7));
    })
    .map(|_| ())
}

// --- AP picker (band-steered / multi-AP SSIDs) ------------------------------

pub fn pick_ap(term: &mut DefaultTerminal, ssid: &str, items: &[String]) -> Option<usize> {
    let mut sel = 0usize;
    loop {
        let _ = term.draw(|frame| {
            let area = frame.area();
            bg(frame, area);
            let block = Block::bordered()
                .border_style(Style::default().fg(GREEN))
                .title(Span::styled(
                    format!(" SELECT AP // {ssid} "),
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                ));
            let rows: Vec<Row> = items
                .iter()
                .enumerate()
                .map(|(i, it)| {
                    let (marker, style) = if i == sel {
                        (
                            " > ",
                            Style::default()
                                .fg(Color::Black)
                                .bg(GREEN)
                                .add_modifier(Modifier::BOLD),
                        )
                    } else {
                        ("   ", Style::default().fg(GREEN))
                    };
                    Row::new(vec![Cell::from(format!("{marker}{it}"))]).style(style)
                })
                .collect();
            let hint = Line::from(Span::styled(
                "  up/down to move   enter to select   q to cancel",
                Style::default().fg(DIM),
            ));
            let h = (items.len() as u16 + 5).min(area.height);
            let rect = centered(area, 60, h);
            let inner = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(rect);
            frame.render_widget(
                Table::new(rows, [Constraint::Min(10)]).block(block),
                inner[0],
            );
            frame.render_widget(Paragraph::new(hint), inner[1]);
        });

        if event::poll(Duration::from_millis(200)).unwrap_or(false) {
            if let Ok(ev) = event::read() {
                if let Some(k) = ev.as_key_press_event() {
                    match k.code {
                        KeyCode::Up | KeyCode::Char('k') => sel = sel.saturating_sub(1),
                        KeyCode::Down | KeyCode::Char('j') => {
                            if sel + 1 < items.len() {
                                sel += 1;
                            }
                        }
                        KeyCode::Enter => return Some(sel),
                        KeyCode::Char('q') | KeyCode::Esc => return None,
                        KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                            return None
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

// --- Dashboard --------------------------------------------------------------

pub fn dashboard(term: &mut DefaultTerminal, d: &Dash) -> io::Result<()> {
    term.draw(|frame| render_dashboard(frame, d)).map(|_| ())
}

fn render_dashboard(frame: &mut Frame, d: &Dash) {
    {
        let area = frame.area();
        bg(frame, area);
        let rows = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(9),
            Constraint::Length(1),
        ])
        .split(area);

        title_bar(frame, rows[0], d);

        let body = Layout::horizontal([Constraint::Length(34), Constraint::Min(24)]).split(rows[1]);
        target_panel(frame, body[0], d);
        clients_panel(frame, body[1], d);

        log_panel(frame, rows[2]);
        footer(frame, rows[3]);
    }
}

fn title_bar(frame: &mut Frame, area: Rect, d: &Dash) {
    let block = Block::bordered().border_style(Style::default().fg(GREEN));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cols = Layout::horizontal([Constraint::Min(10), Constraint::Length(24)]).split(inner);
    let left = Paragraph::new(Line::from(vec![
        Span::styled(
            format!(" KTO v{} ", d.version),
            Style::default()
                .fg(Color::Black)
                .bg(GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "  KICK THEM OUT",
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ),
    ]));
    frame.render_widget(left, cols[0]);

    let (label, col) = if d.scan_only {
        ("PASSIVE", CYAN)
    } else {
        ("ATTACKING", RED)
    };
    let dot = if d.tick.is_multiple_of(2) { "●" } else { " " };
    let right = Paragraph::new(Line::from(vec![
        Span::styled(
            format!("{} ", SPIN[d.tick % SPIN.len()]),
            Style::default().fg(col),
        ),
        Span::styled(
            format!("{dot} {label}  "),
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(fmt_hms(d.elapsed), Style::default().fg(DIM)),
        Span::raw(" "),
    ]))
    .alignment(Alignment::Right);
    frame.render_widget(right, cols[1]);
}

fn target_panel(frame: &mut Frame, area: Rect, d: &Dash) {
    let block = Block::bordered()
        .border_style(Style::default().fg(DIM))
        .title(Span::styled(
            " TARGET ",
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let split = Layout::vertical([Constraint::Min(6), Constraint::Length(3)]).split(inner);

    let field = |k: &str, v: String, c: Color| {
        Line::from(vec![
            Span::styled(format!(" {k:<7}"), Style::default().fg(DIM)),
            Span::styled(v, Style::default().fg(c)),
        ])
    };
    let info = Paragraph::new(vec![
        field("SSID", d.ssid.to_string(), CYAN),
        field("BSSID", d.bssid.clone(), GREEN),
        field("CH", format!("{} ({})", d.channel, d.band), GREEN),
        field("SEC", d.security.to_string(), GREEN),
        field("VECTOR", d.vectors.to_string(), AMBER),
        field("FRAMES", grouped(d.frames), GREEN),
    ]);
    frame.render_widget(info, split[0]);

    let spark = Sparkline::default()
        .block(
            Block::bordered()
                .border_style(Style::default().fg(DIM))
                .title(Span::styled(" TX / s ", Style::default().fg(DIM))),
        )
        .style(Style::default().fg(GREEN))
        .data(d.rate);
    frame.render_widget(spark, split[1]);
}

fn clients_panel(frame: &mut Frame, area: Rect, d: &Dash) {
    let block = Block::bordered()
        .border_style(Style::default().fg(DIM))
        .title(Span::styled(
            format!(" CLIENTS [{}] ", d.clients.len()),
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ));
    let header = Row::new(vec![
        Cell::from(" MAC"),
        Cell::from("BURSTS"),
        Cell::from("LAST"),
        Cell::from("STATE"),
    ])
    .style(Style::default().fg(DIM).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = d
        .clients
        .iter()
        .map(|(mac, bursts, secs)| {
            // Recently transmitting means it's still on (shrugging off the
            // attack); a growing gap means it's dropping; a long gap means gone.
            let (state, scol) = if *secs < 3 {
                ("UP", AMBER)
            } else if *secs < 15 {
                ("quiet", DIM)
            } else {
                ("DOWN", GREEN)
            };
            Row::new(vec![
                Cell::from(format!(" {}", fmt_mac(mac))).style(Style::default().fg(GREEN)),
                Cell::from(grouped(*bursts)).style(Style::default().fg(CYAN)),
                Cell::from(format!("{secs}s")).style(Style::default().fg(DIM)),
                Cell::from(state).style(Style::default().fg(scol)),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(20),
        Constraint::Length(9),
        Constraint::Length(6),
        Constraint::Min(5),
    ];
    frame.render_widget(Table::new(rows, widths).header(header).block(block), area);
}

fn level_style(level: Level) -> (&'static str, Color) {
    match level {
        Level::Info => ("[*]", CYAN),
        Level::Good => ("[+]", GREEN),
        Level::Warn => ("[~]", AMBER),
        Level::Bad => ("[-]", RED),
        Level::Kick => ("[!]", RED),
    }
}

fn log_panel(frame: &mut Frame, area: Rect) {
    let block = Block::bordered()
        .border_style(Style::default().fg(DIM))
        .title(Span::styled(
            " LOG ",
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ));
    let capacity = block.inner(area).height as usize;
    let logs = util::logs_snapshot(capacity.max(1));
    let lines: Vec<Line> = logs
        .iter()
        .map(|l| {
            let (tag, col) = level_style(l.level);
            Line::from(vec![
                Span::styled(format!(" {} ", l.ts), Style::default().fg(DIM)),
                Span::styled(
                    format!("{tag} "),
                    Style::default().fg(col).add_modifier(Modifier::BOLD),
                ),
                Span::styled(l.msg.clone(), Style::default().fg(Color::Gray)),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn footer(frame: &mut Frame, area: Rect) {
    let line = Line::from(vec![
        Span::styled(
            " q ",
            Style::default()
                .fg(Color::Black)
                .bg(GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" quit    ", Style::default().fg(DIM)),
        Span::styled(
            "UP = active   quiet = going silent   DOWN = disconnected",
            Style::default().fg(DIM),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn dashboard_renders_without_panic() {
        let clients = [
            ([0x30, 0x05, 0x05, 0x4a, 0xef, 0x89], 1234u64, 0u64),
            ([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], 12u64, 7u64),
        ];
        let rate: Vec<u64> = (0..60).collect();
        let d = Dash {
            version: "3.0.0",
            ssid: "Orange-0A6D",
            bssid: "62:a6:dd:6d:0a:24".to_string(),
            channel: 11,
            band: "2.4GHz",
            security: "WPA/WPA2",
            vectors: "DEAUTH+DISASSOC",
            scan_only: false,
            frames: 987_654,
            rate: &rate,
            clients: &clients,
            elapsed: 3661,
            tick: 5,
        };
        // Small sizes shake out any layout/subtraction panics.
        for (w, h) in [(80u16, 24u16), (120, 40), (40, 12), (24, 8), (10, 4)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| render_dashboard(f, &d)).unwrap();
        }
    }
}
