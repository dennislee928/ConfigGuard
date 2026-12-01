//! Interactive findings browser (ratatui). Presentation only: findings come
//! from the core engine; secret values are never rendered (excerpts are masked).

use std::collections::HashMap;
use std::io;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};

use configguard_core::{Finding, ScanReport, Severity};

use super::excerpt::masked_lines;
use super::style::{confidence_label, remediation_label};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouping {
    Severity,
    File,
    Service,
}

impl Grouping {
    fn next(self) -> Self {
        match self {
            Grouping::Severity => Grouping::File,
            Grouping::File => Grouping::Service,
            Grouping::Service => Grouping::Severity,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Grouping::Severity => "severity",
            Grouping::File => "file",
            Grouping::Service => "service",
        }
    }
}

/// What the event loop should do after a key press.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    /// User asked to remediate the selected finding (handled by the caller).
    Fix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Row {
    Header(String),
    Item(usize),
}

pub struct App<'a> {
    report: &'a ScanReport,
    sources: HashMap<String, String>,
    redactor: configguard_core::logging::SharedRedactor,
    pub grouping: Grouping,
    pub min_severity: Severity,
    pub confirmed_only: bool,
    pub filter: String,
    pub editing_filter: bool,
    pub show_help: bool,
    rows: Vec<Row>,
    state: ListState,
    pub status: String,
}

impl<'a> App<'a> {
    pub fn new(
        report: &'a ScanReport,
        sources: HashMap<String, String>,
        redactor: configguard_core::logging::SharedRedactor,
    ) -> Self {
        let mut app = App {
            report,
            sources,
            redactor,
            grouping: Grouping::Severity,
            min_severity: Severity::Info,
            confirmed_only: false,
            filter: String::new(),
            editing_filter: false,
            show_help: false,
            rows: vec![],
            state: ListState::default(),
            status: String::new(),
        };
        app.rebuild();
        app
    }

    fn visible(&self, f: &Finding) -> bool {
        if f.severity < self.min_severity || (self.confirmed_only && !f.is_confirmed()) {
            return false;
        }
        if self.filter.is_empty() {
            return true;
        }
        let q = self.filter.to_ascii_lowercase();
        [f.rule_id.as_str(), &f.subject, &f.span.file, &f.title]
            .iter()
            .any(|s| s.to_ascii_lowercase().contains(&q))
            || f.affected_services
                .iter()
                .any(|s| s.to_ascii_lowercase().contains(&q))
    }

    fn rebuild(&mut self) {
        let selected = self.selected().map(|f| f.id.clone());
        let mut groups: Vec<(String, Vec<usize>)> = vec![];
        let mut push = |key: String, i: usize| match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(i),
            None => groups.push((key, vec![i])),
        };
        let mut order: Vec<usize> = (0..self.report.findings.len())
            .filter(|i| self.visible(&self.report.findings[*i]))
            .collect();
        order.sort_by(|a, b| {
            let (fa, fb) = (&self.report.findings[*a], &self.report.findings[*b]);
            fb.severity
                .cmp(&fa.severity)
                .then(fa.span.file.cmp(&fb.span.file))
                .then(fa.span.line.cmp(&fb.span.line))
        });
        for i in order {
            let f = &self.report.findings[i];
            match self.grouping {
                Grouping::Severity => push(f.severity.as_str().to_uppercase(), i),
                Grouping::File => push(f.span.file.clone(), i),
                Grouping::Service => {
                    if f.affected_services.is_empty() {
                        push("(no service)".into(), i);
                    }
                    for s in &f.affected_services {
                        push(format!("service: {s}"), i);
                    }
                }
            }
        }
        if self.grouping == Grouping::File {
            groups.sort_by(|a, b| a.0.cmp(&b.0));
        }
        self.rows = groups
            .into_iter()
            .flat_map(|(k, items)| {
                let n = items.len();
                std::iter::once(Row::Header(format!("{k} ({n})")))
                    .chain(items.into_iter().map(Row::Item))
            })
            .collect();
        let idx = selected
            .and_then(|id| {
                self.rows
                    .iter()
                    .position(|r| matches!(r, Row::Item(i) if self.report.findings[*i].id == id))
            })
            .or_else(|| self.rows.iter().position(|r| matches!(r, Row::Item(_))));
        self.state.select(idx);
    }

    pub fn selected(&self) -> Option<&'a Finding> {
        match self.rows.get(self.state.selected()?) {
            Some(Row::Item(i)) => self.report.findings.get(*i),
            _ => None,
        }
    }

    pub fn visible_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| matches!(r, Row::Item(_)))
            .count()
    }

    fn move_by(&mut self, delta: isize) {
        let items: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, Row::Item(_)))
            .map(|(i, _)| i)
            .collect();
        if items.is_empty() {
            return;
        }
        let cur = self
            .state
            .selected()
            .and_then(|s| items.iter().position(|i| *i == s))
            .unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, items.len() as isize - 1) as usize;
        self.state.select(Some(items[next]));
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.kind != KeyEventKind::Press {
            return Action::None;
        }
        if self.editing_filter {
            match key.code {
                KeyCode::Enter | KeyCode::Esc => self.editing_filter = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.rebuild();
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.rebuild();
                }
                _ => {}
            }
            return Action::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Action::Quit,
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::Home | KeyCode::Char('g') => self.move_by(-isize::MAX / 2),
            KeyCode::End | KeyCode::Char('G') => self.move_by(isize::MAX / 2),
            KeyCode::Tab => {
                self.grouping = self.grouping.next();
                self.rebuild();
            }
            KeyCode::Char('s') => {
                self.min_severity = match self.min_severity {
                    Severity::Info => Severity::Low,
                    Severity::Low => Severity::Medium,
                    Severity::Medium => Severity::High,
                    Severity::High => Severity::Critical,
                    Severity::Critical => Severity::Info,
                };
                self.rebuild();
            }
            KeyCode::Char('c') => {
                self.confirmed_only = !self.confirmed_only;
                self.rebuild();
            }
            KeyCode::Char('/') => {
                self.editing_filter = true;
            }
            KeyCode::Char('?') => self.show_help = !self.show_help,
            KeyCode::Char('f') | KeyCode::Enter => {
                if let Some(f) = self.selected() {
                    return Action::Fix(f.id.0.clone());
                }
            }
            _ => {}
        }
        Action::None
    }

    pub fn draw(&mut self, frame: &mut Frame) {
        let outer = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(5),
                Constraint::Length(1),
            ])
            .split(frame.area());
        self.draw_header(frame, outer[0]);
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(outer[1]);
        self.draw_list(frame, body[0]);
        if self.show_help {
            draw_help(frame, body[1]);
        } else {
            self.draw_detail(frame, body[1]);
        }
        let footer = if self.editing_filter {
            Line::from(vec![
                " filter: ".bold(),
                Span::raw(self.filter.clone()),
                "▏".into(),
                "  (Enter to apply, Esc to close)".dim(),
            ])
        } else if !self.status.is_empty() {
            Line::from(Span::raw(format!(" {}", self.status)))
        } else {
            Line::from(" ↑/↓ move · Tab group · s severity · c confirmed-only · / filter · Enter fix · ? help · q quit".dim())
        };
        frame.render_widget(Paragraph::new(footer), outer[2]);
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let s = &self.report.summary;
        let line = Line::from(vec![
            " ConfigGuard ".bold().reversed(),
            Span::raw(format!("  {} files  ", self.report.files_scanned)),
            Span::styled(
                format!("{} critical ", s.critical),
                sev_style(Severity::Critical),
            ),
            Span::styled(format!("{} high ", s.high), sev_style(Severity::High)),
            Span::styled(format!("{} medium ", s.medium), sev_style(Severity::Medium)),
            Span::styled(format!("{} low ", s.low), sev_style(Severity::Low)),
            Span::raw(format!("{} info", s.info)),
            Span::raw(format!(
                "   grouping: {} · min: {}{}{}",
                self.grouping.label(),
                self.min_severity,
                if self.confirmed_only {
                    " · confirmed only"
                } else {
                    ""
                },
                if self.filter.is_empty() {
                    String::new()
                } else {
                    format!(" · filter: {}", self.filter)
                }
            ))
            .dim(),
        ]);
        frame.render_widget(
            Paragraph::new(line).block(Block::default().borders(Borders::BOTTOM)),
            area,
        );
    }

    fn draw_list(&mut self, frame: &mut Frame, area: Rect) {
        let items: Vec<ListItem> = self
            .rows
            .iter()
            .map(|r| match r {
                Row::Header(h) => ListItem::new(Line::from(Span::styled(
                    h.clone(),
                    Style::default()
                        .add_modifier(Modifier::BOLD)
                        .fg(Color::Cyan),
                ))),
                Row::Item(i) => {
                    let f = &self.report.findings[*i];
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!(" {:<8} ", f.severity.as_str().to_uppercase()),
                            sev_style(f.severity),
                        ),
                        Span::raw(format!("{} ", f.subject)),
                        Span::styled(
                            format!("{}:{}", f.span.file, f.span.line),
                            Style::default().fg(Color::DarkGray),
                        ),
                    ]))
                }
            })
            .collect();
        let title = format!(" Findings ({}) ", self.visible_count());
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, area, &mut self.state);
    }

    fn draw_detail(&self, frame: &mut Frame, area: Rect) {
        let Some(f) = self.selected() else {
            let p = Paragraph::new("No findings match the current filters.")
                .block(Block::default().borders(Borders::ALL).title(" Details "));
            frame.render_widget(p, area);
            return;
        };
        let mut lines: Vec<Line> = vec![
            Line::from(vec![
                Span::styled(
                    format!(" {} ", f.severity.as_str().to_uppercase()),
                    sev_style(f.severity),
                ),
                " ".into(),
                f.title.clone().bold(),
            ]),
            Line::from(vec![
                "rule ".dim(),
                f.rule_id.as_str().to_string().into(),
                "  id ".dim(),
                f.id.0.clone().into(),
            ]),
            Line::from(vec![
                "at ".dim(),
                f.span.to_string().cyan(),
                "  key ".dim(),
                f.subject.clone().bold(),
            ]),
            Line::default(),
        ];
        if let Some((start, excerpt)) = self
            .sources
            .get(&f.span.file)
            .and_then(|t| masked_lines(t, f, &|l| self.redactor.redact(l)))
        {
            for (i, l) in excerpt.into_iter().enumerate() {
                lines.push(Line::from(vec![
                    format!("{:>4} │ ", start as usize + i).dim(),
                    Span::raw(l),
                ]));
            }
            lines.push(Line::default());
        }
        lines.push(Line::from(f.message.clone()));
        lines.push(Line::default());
        lines.push(Line::from("Evidence".bold()));
        for e in &f.evidence {
            lines.push(Line::from(format!("  • {}", e.description)));
        }
        lines.push(Line::from(format!(
            "  • confidence: {} ({})",
            f.confidence,
            confidence_label(f.confidence)
        )));
        if !f.affected_services.is_empty() {
            lines.push(Line::default());
            lines.push(Line::from(vec![
                "Services ".bold(),
                f.affected_services.join(", ").into(),
            ]));
        }
        lines.push(Line::default());
        lines.push(Line::from("Remediation".bold()));
        lines.push(Line::from(f.recommendation.clone()));
        lines.push(Line::from(remediation_label(f.remediation).to_string()).dim());
        let p = Paragraph::new(Text::from(lines))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Details "));
        frame.render_widget(p, area);
    }
}

fn sev_style(s: Severity) -> Style {
    match s {
        Severity::Critical => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        Severity::High => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Severity::Medium => Style::default().fg(Color::Yellow),
        Severity::Low => Style::default().fg(Color::Blue),
        Severity::Info => Style::default().fg(Color::DarkGray),
    }
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let text = "Keys\n\n  ↑ ↓ / j k   move\n  PgUp PgDn   move faster\n  g / G       first / last\n  Tab         group by severity → file → service\n  s           raise minimum severity (wraps)\n  c           confirmed findings only\n  /           filter by rule, key, file, service\n  Enter / f   remediate selected finding (opens `fix`)\n  ?           toggle this help\n  q / Esc     quit\n\nSecret values are never displayed; excerpts are masked.";
    frame.render_widget(
        Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(" Help ")),
        area,
    );
}

/// Run the browser until the user quits or selects a finding to fix.
pub fn run(terminal: &mut DefaultTerminal, app: &mut App) -> io::Result<Action> {
    loop {
        terminal.draw(|f| app.draw(f))?;
        if let Event::Key(key) = event::read()? {
            match app.handle_key(key) {
                Action::None => {}
                other => return Ok(other),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_core::logging::SharedRedactor;
    use configguard_core::{LoadOptions, Profile, RunContext, scan};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn report() -> (ScanReport, HashMap<String, String>, SharedRedactor) {
        let red = SharedRedactor::new();
        let ctx = RunContext::new(Profile::CliScan, red.clone());
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/vulnerable/basic-compose");
        let (ws, r) = scan(&ctx, &dir, &LoadOptions::default()).unwrap();
        (
            r,
            ws.files
                .iter()
                .map(|f| (f.path.clone(), f.text.clone()))
                .collect(),
            red,
        )
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn navigation_grouping_and_filters() {
        let (r, src, red) = report();
        let mut app = App::new(&r, src, red);
        let first = app.selected().unwrap().id.clone();
        assert_eq!(
            app.selected().unwrap().severity,
            Severity::Critical,
            "sorted by severity"
        );
        app.handle_key(key(KeyCode::Down));
        assert_ne!(app.selected().unwrap().id, first);
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.grouping, Grouping::File);
        let all = app.visible_count();
        app.handle_key(key(KeyCode::Char('c')));
        assert!(
            app.visible_count() < all,
            "confirmed-only hides inferred findings"
        );
        app.handle_key(key(KeyCode::Char('c')));
        app.handle_key(key(KeyCode::Char('/')));
        for ch in "jwt".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert!(app.visible_count() >= 1 && app.visible_count() < all);
        assert!(matches!(
            app.handle_key(key(KeyCode::Enter)),
            Action::Fix(_)
        ));
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Action::Quit);
    }

    #[test]
    fn renders_without_secret_values() {
        let (r, src, red) = report();
        let mut app = App::new(&r, src, red);
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        for _ in 0..r.findings.len() {
            term.draw(|f| app.draw(f)).unwrap();
            let buf = term.backend().buffer().clone();
            let text: String = buf.content().iter().map(|c| c.symbol()).collect();
            for secret in ["admin123", "changeme", "letmein", "tok_live"] {
                assert!(!text.contains(secret), "TUI rendered a secret value");
            }
            app.handle_key(key(KeyCode::Down));
        }
    }
}
