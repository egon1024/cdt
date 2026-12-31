#![cfg(all(target_os = "linux", feature = "tui"))]

use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::options::{TuiViewPickerLine, ViewId};
use crate::window::Aggregator;

use super::config_panel::format_config_lines;
use super::live_ingest::LivePipeline;
use super::stats::StatusBar;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    Help {
        scroll: u16,
    },
    ViewPicker {
        scroll: u16,
        cursor: usize,
    },
    PanelPicker {
        scroll: u16,
    },
    Pipeline {
        scroll: u16,
    },
    Workers {
        scroll: u16,
    },
    Stats {
        scroll: u16,
    },
    Config {
        scroll: u16,
    },
    /// Warnings (e.g. topology); auto-opens when non-empty.
    Notices {
        scroll: u16,
    },
    QnameLevelInput {
        buf: String,
    },
}

impl Modal {
    pub fn is_open(&self) -> bool {
        !matches!(self, Modal::None)
    }

    pub fn open(&mut self, next: Modal) {
        *self = next;
    }

    pub fn dismiss(&mut self) {
        *self = Modal::None;
    }

    fn scroll_up(&mut self) {
        match self {
            Modal::Help { scroll }
            | Modal::ViewPicker { scroll, .. }
            | Modal::PanelPicker { scroll }
            | Modal::Pipeline { scroll }
            | Modal::Workers { scroll }
            | Modal::Stats { scroll }
            | Modal::Config { scroll }
            | Modal::Notices { scroll } => {
                *scroll = scroll.saturating_sub(1);
            }
            _ => {}
        }
    }

    fn scroll_down(&mut self, max: u16) {
        match self {
            Modal::Help { scroll }
            | Modal::ViewPicker { scroll, .. }
            | Modal::PanelPicker { scroll }
            | Modal::Pipeline { scroll }
            | Modal::Workers { scroll }
            | Modal::Stats { scroll }
            | Modal::Config { scroll }
            | Modal::Notices { scroll } => {
                *scroll = (*scroll + 1).min(max);
            }
            _ => {}
        }
    }
}

pub struct KeyResult {
    pub quit: bool,
    pub force_redraw: bool,
}

/// Live TUI context for modal scroll bounds and config/stats line counts.
pub struct LiveTuiScrollContext<'a> {
    pub iface: &'a str,
    pub capture_threads: u32,
    pub fanout_group: Option<u32>,
    pub hint_lines: &'a [String],
    pub status: &'a StatusBar,
}

#[allow(clippy::too_many_arguments)]
pub fn handle_key(
    modal: &mut Modal,
    view: &mut ViewId,
    agg: &mut Aggregator,
    pipeline: &mut LivePipeline,
    options: &mut crate::options::FluxOptions,
    code: KeyCode,
    modifiers: KeyModifiers,
    scroll_ctx: Option<&LiveTuiScrollContext<'_>>,
) -> KeyResult {
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        return KeyResult {
            quit: true,
            force_redraw: true,
        };
    }

    if code == KeyCode::Char('q') {
        if modal.is_open() {
            mark_notices_read_if_open(modal, pipeline);
            modal.dismiss();
            return KeyResult {
                quit: false,
                force_redraw: true,
            };
        }
        return KeyResult {
            quit: true,
            force_redraw: true,
        };
    }

    if code == KeyCode::Esc {
        if modal.is_open() {
            mark_notices_read_if_open(modal, pipeline);
            modal.dismiss();
            return KeyResult {
                quit: false,
                force_redraw: true,
            };
        }
        return KeyResult {
            quit: false,
            force_redraw: false,
        };
    }

    if code == KeyCode::Backspace
        && modal.is_open()
        && !matches!(modal, Modal::QnameLevelInput { .. })
    {
        mark_notices_read_if_open(modal, pipeline);
        modal.dismiss();
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }

    if (matches!(code, KeyCode::Char('U'))
        || (matches!(code, KeyCode::Char('u')) && modifiers.contains(KeyModifiers::SHIFT)))
        && matches!(modal, Modal::None)
    {
        let on = !options.enrich_show_unknown;
        options.enrich_show_unknown = on;
        options.ede_show_no_ede = on;
        let state = if on { "on" } else { "off" };
        pipeline.session_notices.push_line(format!(
            "missing-dimension rows {state} · (unknown) · no EDE"
        ));
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }

    if let Some(result) = try_modal_launcher(modal, pipeline, view, options, code, modifiers) {
        return result;
    }

    match modal.clone() {
        Modal::QnameLevelInput { buf } => handle_qname_input(modal, view, code, buf),
        Modal::ViewPicker { .. } => handle_view_picker(modal, view, agg, options, code),
        Modal::PanelPicker { .. } => handle_panel_picker(modal, pipeline, code),
        Modal::Workers { .. } => {
            handle_workers_modal(modal, agg, pipeline, options, code, scroll_ctx)
        }
        Modal::Help { .. }
        | Modal::Pipeline { .. }
        | Modal::Stats { .. }
        | Modal::Config { .. }
        | Modal::Notices { .. } => {
            let lines = modal_scroll_line_count(modal, agg, pipeline, options, scroll_ctx, view);
            handle_scroll_modal(modal, code, lines)
        }
        Modal::None => handle_main_keys(view, agg, pipeline, options, code),
    }
}

/// Keys that belong to the open picker/entry modal, not global launchers.
fn launcher_suppressed(modal: &Modal, code: KeyCode) -> bool {
    match modal {
        Modal::PanelPicker { .. } => matches!(
            code,
            KeyCode::Char('l')
                | KeyCode::Char('w')
                | KeyCode::Char('h')
                | KeyCode::Char('?')
                | KeyCode::Char('u')
                | KeyCode::Char('c')
                | KeyCode::Char('!')
        ),
        Modal::ViewPicker { .. } => view_action(code).is_some(),
        Modal::QnameLevelInput { .. } => match code {
            KeyCode::Backspace | KeyCode::Enter => true,
            KeyCode::Char(c) => c.is_ascii_digit(),
            _ => false,
        },
        Modal::Workers { .. } => {
            matches!(
                code,
                KeyCode::Char('+') | KeyCode::Char('=') | KeyCode::Char('-')
            )
        }
        Modal::Help { .. }
        | Modal::Pipeline { .. }
        | Modal::Stats { .. }
        | Modal::Config { .. }
        | Modal::Notices { .. }
        | Modal::None => false,
    }
}

/// Open/replace a top-level modal from any UI state (listeners, help, another picker, etc.).
fn mark_notices_read_if_open(modal: &Modal, pipeline: &mut LivePipeline) {
    if matches!(modal, Modal::Notices { .. }) {
        pipeline.session_notices.mark_all_read();
    }
}

fn try_modal_launcher(
    modal: &mut Modal,
    pipeline: &LivePipeline,
    view: &ViewId,
    options: &crate::options::FluxOptions,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> Option<KeyResult> {
    if launcher_suppressed(modal, code) {
        return None;
    }
    let needs = options.enrichment_requirements_for(Some(view));
    let picker_lines = ViewId::tui_picker_lines(&needs, options);
    let cursor = picker_lines
        .iter()
        .position(|l| matches!(l, TuiViewPickerLine::View(v) if v == view))
        .unwrap_or(0);
    let next = match code {
        KeyCode::Char('p') => Some(Modal::PanelPicker { scroll: 0 }),
        KeyCode::Char('v') => Some(Modal::ViewPicker { scroll: 0, cursor }),
        KeyCode::Char('w') => Some(Modal::Workers { scroll: 0 }),
        KeyCode::Char('l') => Some(Modal::QnameLevelInput { buf: String::new() }),
        KeyCode::Char('?') | KeyCode::Char('h') => Some(Modal::Help { scroll: 0 }),
        KeyCode::Char('u') if !modifiers.contains(KeyModifiers::SHIFT) => {
            Some(Modal::Stats { scroll: 0 })
        }
        KeyCode::Char('c') => Some(Modal::Config { scroll: 0 }),
        KeyCode::Char('!') if !pipeline.session_notices.is_empty() => {
            Some(Modal::Notices { scroll: 0 })
        }
        _ => None,
    };
    next.map(|m| {
        modal.open(m);
        KeyResult {
            quit: false,
            force_redraw: true,
        }
    })
}

fn handle_qname_input(
    modal: &mut Modal,
    view: &mut ViewId,
    code: KeyCode,
    buf: String,
) -> KeyResult {
    let mut buf = buf;
    match code {
        KeyCode::Backspace => {
            buf.pop();
            *modal = Modal::QnameLevelInput { buf };
        }
        KeyCode::Enter => {
            if let Ok(n) = buf.parse::<u8>() {
                if (1..=9).contains(&n) {
                    *view = ViewId::QnameLevel(n);
                }
            }
            modal.dismiss();
        }
        KeyCode::Char(c) if c.is_ascii_digit() && buf.is_empty() => {
            buf.push(c);
            *modal = Modal::QnameLevelInput { buf };
        }
        _ => {}
    }
    KeyResult {
        quit: false,
        force_redraw: true,
    }
}

fn apply_live_enrich_needs(
    agg: &mut Aggregator,
    options: &crate::options::FluxOptions,
    view: &ViewId,
) {
    agg.eval_ctx.enrich_needs = options.enrichment_requirements_for(Some(view));
}

fn cycle_tui_view(
    view: &mut ViewId,
    agg: &mut Aggregator,
    options: &crate::options::FluxOptions,
    forward: bool,
) {
    let needs = options.enrichment_requirements_for(Some(view));
    let catalog = ViewId::tui_cycle_views(&needs, options);
    if catalog.is_empty() {
        return;
    }
    let idx = catalog.iter().position(|v| v == view).unwrap_or(0);
    let next = if forward {
        (idx + 1) % catalog.len()
    } else {
        (idx + catalog.len() - 1) % catalog.len()
    };
    *view = catalog[next].clone();
    apply_live_enrich_needs(agg, options, view);
}

fn picker_focus_step(lines: &[TuiViewPickerLine], cursor: usize, down: bool) -> usize {
    if lines.is_empty() {
        return 0;
    }
    if down {
        let mut i = cursor + 1;
        while i < lines.len() {
            if matches!(lines[i], TuiViewPickerLine::View(_)) {
                return i;
            }
            i += 1;
        }
        cursor
    } else {
        let mut i = cursor;
        while i > 0 {
            i -= 1;
            if matches!(lines[i], TuiViewPickerLine::View(_)) {
                return i;
            }
        }
        cursor
    }
}

fn view_action(code: KeyCode) -> Option<ViewId> {
    match code {
        KeyCode::Char('s') => Some(ViewId::Sources),
        KeyCode::Char('d') => Some(ViewId::Destinations),
        KeyCode::Char('t') => Some(ViewId::Qtype),
        KeyCode::Char('r') => Some(ViewId::Rcode),
        KeyCode::Char('o') => Some(ViewId::Opcode),
        KeyCode::Char(c) if c.is_ascii_digit() => {
            let n = c.to_digit(10)? as u8;
            if (1..=9).contains(&n) {
                Some(ViewId::QnameLevel(n))
            } else {
                None
            }
        }
        _ => None,
    }
}

enum PanelAction {
    Pipeline,
    Workers,
    Help,
    Stats,
    Config,
    Notices,
}

fn panel_action(code: KeyCode) -> Option<PanelAction> {
    match code {
        KeyCode::Char('l') => Some(PanelAction::Pipeline),
        KeyCode::Char('w') => Some(PanelAction::Workers),
        KeyCode::Char('?') | KeyCode::Char('h') => Some(PanelAction::Help),
        KeyCode::Char('u') => Some(PanelAction::Stats),
        KeyCode::Char('c') => Some(PanelAction::Config),
        KeyCode::Char('!') => Some(PanelAction::Notices),
        _ => None,
    }
}

fn handle_view_picker(
    modal: &mut Modal,
    view: &mut ViewId,
    agg: &mut Aggregator,
    options: &crate::options::FluxOptions,
    code: KeyCode,
) -> KeyResult {
    let Modal::ViewPicker { scroll, cursor } = modal else {
        return KeyResult {
            quit: false,
            force_redraw: false,
        };
    };
    let needs = options.enrichment_requirements_for(Some(view));
    let lines = ViewId::tui_picker_lines(&needs, options);
    if lines.is_empty() {
        return KeyResult {
            quit: false,
            force_redraw: false,
        };
    }
    if matches!(code, KeyCode::Up | KeyCode::Char('k')) {
        *cursor = picker_focus_step(&lines, *cursor, false);
        *scroll = (*scroll).min((*cursor as u16).saturating_sub(2));
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    if matches!(code, KeyCode::Down | KeyCode::Char('j')) {
        *cursor = picker_focus_step(&lines, *cursor, true);
        if *cursor as u16 > *scroll + 12 {
            *scroll = (*cursor as u16).saturating_sub(2);
        }
        let display = view_picker_display_lines(options, &needs, *cursor);
        let max = scroll_max_offset(display.len(), estimated_modal_content_rows());
        *scroll = (*scroll).min(max);
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    if code == KeyCode::Enter {
        if let TuiViewPickerLine::View(v) = &lines[*cursor] {
            *view = v.clone();
            apply_live_enrich_needs(agg, options, view);
            modal.dismiss();
        }
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    if let Some(v) = view_action(code) {
        *view = v;
        apply_live_enrich_needs(agg, options, view);
        modal.dismiss();
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    KeyResult {
        quit: false,
        force_redraw: false,
    }
}

fn handle_panel_picker(modal: &mut Modal, pipeline: &LivePipeline, code: KeyCode) -> KeyResult {
    let line_count = panel_picker_lines(!pipeline.session_notices.is_empty()).len();
    if matches!(
        code,
        KeyCode::Up
            | KeyCode::Char('k')
            | KeyCode::Down
            | KeyCode::Char('j')
            | KeyCode::PageUp
            | KeyCode::PageDown
    ) {
        return handle_scroll_modal(modal, code, line_count);
    }
    if let Some(action) = panel_action(code) {
        match action {
            PanelAction::Pipeline => modal.open(Modal::Pipeline { scroll: 0 }),
            PanelAction::Workers => modal.open(Modal::Workers { scroll: 0 }),
            PanelAction::Help => modal.open(Modal::Help { scroll: 0 }),
            PanelAction::Stats => modal.open(Modal::Stats { scroll: 0 }),
            PanelAction::Config => modal.open(Modal::Config { scroll: 0 }),
            PanelAction::Notices => modal.open(Modal::Notices { scroll: 0 }),
        }
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    KeyResult {
        quit: false,
        force_redraw: false,
    }
}

fn handle_workers_modal(
    modal: &mut Modal,
    agg: &Aggregator,
    pipeline: &mut LivePipeline,
    options: &mut crate::options::FluxOptions,
    code: KeyCode,
    scroll_ctx: Option<&LiveTuiScrollContext<'_>>,
) -> KeyResult {
    if matches!(code, KeyCode::Up | KeyCode::Char('k')) {
        modal.scroll_up();
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    if matches!(code, KeyCode::Down | KeyCode::Char('j')) {
        let lines =
            modal_scroll_line_count(modal, agg, pipeline, options, scroll_ctx, &ViewId::Sources);
        handle_scroll_modal(modal, code, lines);
        return KeyResult {
            quit: false,
            force_redraw: true,
        };
    }
    match code {
        KeyCode::Char('+') | KeyCode::Char('=') => {
            let n = pipeline.worker_count().saturating_add(1);
            pipeline.resize_workers(n);
            options.workers = n;
        }
        KeyCode::Char('-') => {
            let n = pipeline.worker_count().saturating_sub(1).max(1);
            pipeline.resize_workers(n);
            options.workers = n;
        }
        _ => {}
    }
    KeyResult {
        quit: false,
        force_redraw: true,
    }
}

fn scroll_max_offset(line_count: usize, content_h: u16) -> u16 {
    line_count
        .saturating_sub(content_h as usize)
        .min(u16::MAX as usize) as u16
}

fn estimated_modal_content_rows() -> u16 {
    let (_, term_h) = crossterm::terminal::size().unwrap_or((80, 24));
    let popup_h = (term_h as u32 * 60 / 100).max(10) as u16;
    let popup_w = (term_h as u32 * 78 / 100).max(20) as u16;
    modal_content_height(Rect::new(0, 0, popup_w, popup_h))
}

fn modal_scroll_line_count(
    modal: &Modal,
    agg: &Aggregator,
    pipeline: &LivePipeline,
    options: &crate::options::FluxOptions,
    scroll_ctx: Option<&LiveTuiScrollContext<'_>>,
    view: &ViewId,
) -> usize {
    match modal {
        Modal::Help { .. } => help_lines(agg.smart_qname_labels, options).len(),
        Modal::Notices { .. } => pipeline.session_notices.modal_lines().len(),
        Modal::PanelPicker { .. } => panel_picker_lines(!pipeline.session_notices.is_empty()).len(),
        Modal::Stats { .. } => scroll_ctx
            .map(|c| c.status.format_detail_lines().len())
            .unwrap_or(1),
        Modal::Config { .. } => scroll_ctx
            .map(|c| {
                format_config_lines(
                    options,
                    &pipeline.listeners,
                    c.iface,
                    c.fanout_group,
                    c.status.effective_window_secs,
                    agg.filter.header.qr,
                    pipeline,
                )
                .len()
            })
            .unwrap_or(1),
        Modal::Pipeline { .. } => scroll_ctx
            .map(|c| {
                pipeline_lines(
                    c.iface,
                    c.capture_threads,
                    c.fanout_group,
                    pipeline,
                    c.hint_lines,
                )
                .len()
            })
            .unwrap_or(1),
        Modal::Workers { .. } => scroll_ctx
            .map(|c| {
                scaling_lines(
                    c.iface,
                    c.capture_threads,
                    c.fanout_group,
                    pipeline,
                    c.hint_lines,
                )
                .len()
            })
            .unwrap_or(1),
        Modal::ViewPicker { cursor, .. } => {
            let needs = options.enrichment_requirements_for(Some(view));
            view_picker_display_lines(options, &needs, *cursor).len()
        }
        Modal::None | Modal::QnameLevelInput { .. } => 0,
    }
}

fn handle_scroll_modal(modal: &mut Modal, code: KeyCode, line_count: usize) -> KeyResult {
    let max = scroll_max_offset(line_count, estimated_modal_content_rows());
    if matches!(code, KeyCode::Up | KeyCode::Char('k')) {
        modal.scroll_up();
    } else if matches!(code, KeyCode::Down | KeyCode::Char('j')) {
        modal.scroll_down(max);
    } else if matches!(code, KeyCode::PageUp) {
        for _ in 0..5 {
            modal.scroll_up();
        }
    } else if matches!(code, KeyCode::PageDown) {
        for _ in 0..5 {
            modal.scroll_down(max);
        }
    }
    KeyResult {
        quit: false,
        force_redraw: true,
    }
}

fn handle_main_keys(
    view: &mut ViewId,
    agg: &mut Aggregator,
    pipeline: &mut LivePipeline,
    options: &mut crate::options::FluxOptions,
    code: KeyCode,
) -> KeyResult {
    match code {
        KeyCode::Char('g') => {
            let on = !agg.smart_qname_labels;
            agg.set_smart_qname_labels(on);
        }
        KeyCode::Char('+') | KeyCode::Char('=') => {
            let n = pipeline.worker_count().saturating_add(1);
            pipeline.resize_workers(n);
            options.workers = n;
        }
        KeyCode::Char('-') => {
            let n = pipeline.worker_count().saturating_sub(1).max(1);
            pipeline.resize_workers(n);
            options.workers = n;
        }
        KeyCode::Char('f') => {
            let mut picker = crate::filter::PickerState::Closed;
            let _ = crate::filter::picker_key(&mut picker, 'f');
        }
        KeyCode::Char('R') => {
            options.rate_mode = match options.rate_mode {
                crate::options::RateMode::Window => crate::options::RateMode::Tick,
                crate::options::RateMode::Tick => crate::options::RateMode::Window,
            };
        }
        KeyCode::Char('S') => {
            options.view_sort = match options.view_sort {
                crate::options::ViewSort::Count => crate::options::ViewSort::Rate,
                crate::options::ViewSort::Rate => crate::options::ViewSort::Count,
            };
        }
        KeyCode::Tab => {
            cycle_tui_view(view, agg, options, true);
        }
        KeyCode::BackTab => {
            cycle_tui_view(view, agg, options, false);
        }
        other => {
            if let Some(v) = view_action(other) {
                *view = v;
                apply_live_enrich_needs(agg, options, view);
            }
        }
    }
    KeyResult {
        quit: false,
        force_redraw: true,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render_modal(
    f: &mut Frame<'_>,
    modal: &mut Modal,
    iface: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    pipeline: &LivePipeline,
    options: &crate::options::FluxOptions,
    hint_lines: &[String],
    smart_qname: bool,
    status: &StatusBar,
) {
    if matches!(modal, Modal::None) {
        return;
    }
    let (title, lines) = match modal {
        Modal::None => return,
        Modal::Help { .. } => ("Help", help_lines(smart_qname, options)),
        Modal::ViewPicker { cursor, .. } => {
            let needs = options.enrichment_requirements_for(None);
            ("Views", view_picker_display_lines(options, &needs, *cursor))
        }
        Modal::PanelPicker { .. } => (
            "Panels",
            panel_picker_lines(!pipeline.session_notices.is_empty()),
        ),
        Modal::Pipeline { .. } => (
            "Pipeline",
            pipeline_lines(iface, capture_threads, fanout_group, pipeline, hint_lines),
        ),
        Modal::Workers { .. } => (
            "Scaling",
            scaling_lines(iface, capture_threads, fanout_group, pipeline, hint_lines),
        ),
        Modal::Stats { .. } => ("Stats", status.format_detail_lines()),
        Modal::Config { .. } => (
            "Config",
            format_config_lines(
                options,
                &pipeline.listeners,
                iface,
                fanout_group,
                status.effective_window_secs,
                status.filter.qr,
                pipeline,
            ),
        ),
        Modal::Notices { .. } => ("Notices", pipeline.session_notices.modal_lines()),
        Modal::QnameLevelInput { buf } => {
            let popup = centered_rect(50, 20, f.area());
            f.render_widget(Clear, popup);
            let text = format!("QName view label level (1–9)\n\nLevel: {buf}_");
            f.render_widget(
                Paragraph::new(text)
                    .block(
                        Block::default()
                            .title("QName level")
                            .title_bottom(Line::from("Enter confirm · Esc dismiss"))
                            .borders(Borders::ALL),
                    )
                    .alignment(Alignment::Left),
                popup,
            );
            return;
        }
    };

    let popup = centered_rect(78, 60, f.area());
    f.render_widget(Clear, popup);
    let content_h = modal_content_height(popup);
    let max_scroll = scroll_max_offset(lines.len(), content_h);
    let scroll = match modal {
        Modal::Help { scroll }
        | Modal::ViewPicker { scroll, .. }
        | Modal::PanelPicker { scroll }
        | Modal::Pipeline { scroll }
        | Modal::Workers { scroll }
        | Modal::Stats { scroll }
        | Modal::Config { scroll }
        | Modal::Notices { scroll } => {
            *scroll = (*scroll).min(max_scroll);
            *scroll
        }
        Modal::None | Modal::QnameLevelInput { .. } => 0,
    };
    let footer = modal_footer(lines.len(), content_h);
    let body = scrollable_text(&lines, scroll, content_h);
    f.render_widget(
        Paragraph::new(body)
            .block(
                Block::default()
                    .title(title)
                    .title_bottom(Line::from(footer))
                    .borders(Borders::ALL),
            )
            .wrap(Wrap { trim: false }),
        popup,
    );
}

/// Inner paragraph height for a titled modal block (top title + bottom footer).
fn modal_content_height(area: Rect) -> u16 {
    Block::default()
        .title(" ")
        .title_bottom(Line::from(" "))
        .borders(Borders::ALL)
        .inner(area)
        .height
}

fn inside_tmux() -> bool {
    std::env::var_os("TMUX").is_some()
}

fn modal_footer(line_count: usize, content_height: u16) -> String {
    let mut footer = if inside_tmux() {
        "Backspace dismiss · Esc may lag (tmux escape-time; see ?)".to_string()
    } else {
        "Esc or Backspace dismiss".to_string()
    };
    if line_count > content_height as usize {
        footer.push_str(" · ↑/↓ j/k scroll");
    }
    footer
}

fn scrollable_text(lines: &[String], scroll: u16, visible_rows: u16) -> String {
    let skip = scroll as usize;
    let take = visible_rows as usize;
    lines
        .iter()
        .skip(skip)
        .take(take)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}

fn help_lines(smart_qname: bool, options: &crate::options::FluxOptions) -> Vec<String> {
    let smart = if smart_qname { "on" } else { "off" };
    let mut lines = vec![
        "Views (main table)".into(),
        "  v             view picker — enrichment, latency, iface, qname levels".into(),
        "  Tab / S-Tab   cycle views (picker list; skips section headers)".into(),
        "  U (Shift+u)   missing-dimension rows: enrichment (unknown), EDE (no EDE)".into(),
        "  s d t r o     sources, destinations, qtype, rcode, opcode (shortcuts)".into(),
        "  1–9           qname grouping at label level N (shortcut)".into(),
        "  l             set qname level (1–9) via prompt".into(),
        "".into(),
        "Panels (modals)".into(),
        "  p             panel picker".into(),
        "  p → l/w/u/c/!/h pipeline, scaling, stats, config, notices, help".into(),
        "  u             stats (live counters)".into(),
        "  c             session config (interfaces, options)".into(),
        "  !             warnings (topology, etc.)".into(),
        "  w             scaling — parse threads +/- (shortcut)".into(),
        "".into(),
        "Notices".into(),
        "  !             session warnings (topology); enrichment DB lines stay in !".into(),
        "  Topology duplicate capture auto-opens Notices once at startup".into(),
        "".into(),
        "Scaling".into(),
        "  + / -         parse threads (also in w modal)".into(),
        "".into(),
        "Labels".into(),
        format!("  g             toggle smart qname aggregation ({smart})"),
        "                (PSL-aware: e.g. example.co.uk at level 2)".into(),
        "".into(),
        "Rate and sort".into(),
        format!(
            "  R             toggle rate: {} (window vs tick QPS)",
            crate::view::rate_mode_label(options.rate_mode)
        ),
        format!(
            "  S             toggle sort: {} (count vs rate)",
            match options.view_sort {
                crate::options::ViewSort::Count => "count",
                crate::options::ViewSort::Rate => "rate",
            }
        ),
        "  +rate= / +sort=  CLI overrides".into(),
        "".into(),
        "Other".into(),
        "  ? or h        this help".into(),
        "  Esc, Backspace  close modal (does not quit)".into(),
        "  q             close modal, or quit when none open".into(),
        "  Ctrl+C        quit".into(),
    ];
    if inside_tmux() {
        lines.push("".into());
        lines.push("tmux (Esc latency)".into());
        lines.push("  Backspace     dismiss without delay".into());
        lines.push("  escape-time   add to ~/.tmux.conf:".into());
        lines.push("                set -g escape-time 0".into());
        lines.push("                then: tmux source-file ~/.tmux.conf".into());
        lines.push("  Terminator    outside tmux does not pass kitty Esc fix;".into());
        lines.push("                tmux holds Esc for sequence detection".into());
        lines.push("  1–9           use top-row keys; numpad may lag like Esc".into());
    } else {
        lines.push("".into());
        lines.push("  Backspace     instant dismiss if Esc feels slow".into());
    }
    lines
}

fn view_picker_display_lines(
    options: &crate::options::FluxOptions,
    needs: &crate::enrich::EnrichmentNeeds,
    cursor: usize,
) -> Vec<String> {
    let mut lines = vec![
        "↑/↓ or j/k to move · Enter to select · Esc to close".into(),
        "Single-key s d t r o 1-9 still work when this picker is open".into(),
        "".into(),
    ];
    for (i, entry) in ViewId::tui_picker_lines(needs, options)
        .into_iter()
        .enumerate()
    {
        match entry {
            TuiViewPickerLine::Section(title) => {
                if !lines.last().is_some_and(|l: &String| l.is_empty()) {
                    lines.push(String::new());
                }
                lines.push(format!("── {title} ──"));
            }
            TuiViewPickerLine::View(id) => {
                let mark = if i == cursor { '>' } else { ' ' };
                lines.push(format!("{mark} {}", id.tui_label()));
            }
        }
    }
    lines
}

fn panel_picker_lines(has_notices: bool) -> Vec<String> {
    let mut lines = vec![
        "Choose a panel (key opens it):".into(),
        "".into(),
        "  l   Pipeline".into(),
        "  w   Scaling".into(),
        "  u   Stats".into(),
        "  c   Config".into(),
    ];
    if has_notices {
        lines.push("  !   Notices (warnings)".into());
    }
    lines.push("  h   Help".into());
    lines
}

fn pipeline_diagram(capture: u32, flow: u32, parse: usize) -> String {
    format!("  capture({capture})  ->  flow({flow})  ->  parse({parse})")
}

fn kv_line(key: &str, value: impl std::fmt::Display) -> String {
    format!("  {key}: {value}")
}

fn pipeline_lines(
    iface: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    pipeline: &LivePipeline,
    hint_lines: &[String],
) -> Vec<String> {
    let fanout = fanout_group
        .map(|g| format!("kernel PACKET_FANOUT group {g}"))
        .unwrap_or_else(|| "single capture path (no fanout)".into());
    let flow = pipeline.flow_threads();
    let parse = pipeline.worker_count();
    let mut out = vec![
        pipeline_diagram(capture_threads, flow, parse),
        String::new(),
    ];
    out.push("== Capture ==".into());
    out.push(kv_line("interface", iface));
    out.push(kv_line("capture threads", capture_threads));
    out.push(kv_line("fanout", fanout));
    out.push(String::new());
    out.push("== Flow ==".into());
    out.push(kv_line("flow threads", flow));
    out.push("  (virtual hash buckets)".into());
    out.push(String::new());
    out.push("== Parse ==".into());
    out.push(kv_line("parse threads", parse));
    out.push(kv_line(
        "busy",
        format!("{}%", pipeline.parse_busy_percent()),
    ));
    out.push(kv_line("queue depth", pipeline.queue_depth()));
    out.push(String::new());
    out.push("== Tuning hints ==".into());
    if hint_lines.is_empty() {
        out.push("  (none)".into());
    } else {
        for h in hint_lines {
            out.push(format!("  {h}"));
        }
    }
    out
}

fn scaling_lines(
    iface: &str,
    capture_threads: u32,
    fanout_group: Option<u32>,
    pipeline: &LivePipeline,
    hint_lines: &[String],
) -> Vec<String> {
    let fanout = fanout_group
        .map(|g| format!("fanout group {g}"))
        .unwrap_or_else(|| "no fanout".into());
    let flow = pipeline.flow_threads();
    let parse = pipeline.worker_count();
    let mut out = vec![
        pipeline_diagram(capture_threads, flow, parse),
        String::new(),
    ];
    out.push("Adjust parse threads with + / - (live only).".into());
    out.push("Capture and flow thread counts: set at startup (CLI).".into());
    out.push(String::new());
    out.push("== Threads ==".into());
    out.push(kv_line("interface", iface));
    out.push(kv_line("capture threads", capture_threads));
    out.push(kv_line("fanout", fanout));
    out.push(kv_line("flow threads", flow));
    out.push(kv_line("parse threads", parse));
    out.push(kv_line(
        "busy",
        format!("{}%", pipeline.parse_busy_percent()),
    ));
    out.push(kv_line("queue depth", pipeline.queue_depth()));
    out.push(String::new());
    out.push("== Tuning hints ==".into());
    if hint_lines.is_empty() {
        out.push("  (none)".into());
    } else {
        for h in hint_lines {
            out.push(format!("  {h}"));
        }
    }
    out
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
