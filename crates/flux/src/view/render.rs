use std::collections::HashMap;

use crate::filter::QrSelection;
use crate::flow::LatencyKeyStats;
use crate::options::{RateMode, ViewId, ViewSort, WindowMode};
use crate::view::rate::{
    RateContext, apply_view_sort, format_rate_value, rate_for_row, rate_mode_label,
};
use crate::view::snapshot::{ViewCounts, apply_key_cap, rows_for_view};

#[derive(Debug, Clone)]
pub struct TableDisplay {
    pub rate_mode: RateMode,
    pub view_sort: ViewSort,
    pub window: WindowMode,
    pub effective_window_secs: Option<u64>,
    pub counted_span_secs: Option<u64>,
    pub tick_prev: Option<HashMap<String, u64>>,
    pub tick_interval_secs: f64,
    pub replay_wall_secs: Option<f64>,
}

impl Default for TableDisplay {
    fn default() -> Self {
        Self {
            rate_mode: RateMode::Window,
            view_sort: ViewSort::Count,
            window: WindowMode::Seconds(30),
            effective_window_secs: None,
            counted_span_secs: None,
            tick_prev: None,
            tick_interval_secs: 1.0,
            replay_wall_secs: None,
        }
    }
}

pub fn render_table_header(title: &str, total: u64, display: &TableDisplay) -> String {
    render_table_header_with_basis(title, total, display, None)
}

/// When `percent_of_responses` is set and differs from `total`, the banner notes that row
/// percentages use the response count (e.g. EDE view with `+qr=both`).
pub fn render_table_header_with_basis(
    title: &str,
    total: u64,
    display: &TableDisplay,
    percent_of_responses: Option<u64>,
) -> String {
    let rate = rate_mode_label(display.rate_mode);
    let sort = match display.view_sort {
        ViewSort::Count => "count",
        ViewSort::Rate => "rate",
    };
    let pct_note = percent_of_responses
        .filter(|&r| r > 0 && r != total)
        .map(|r| format!(" · % of {r} responses"))
        .unwrap_or_default();
    format!("=== {title} ({total} messages{pct_note}) · +rate={rate} sort={sort} ===\n")
}

fn count_view_percent_denominator(view: &ViewId, counts: &ViewCounts, filter_total: u64) -> u64 {
    if matches!(view, ViewId::Ede | ViewId::SrcXEde) {
        counts.responses_total.max(1)
    } else {
        filter_total.max(1)
    }
}

fn count_view_percent_column_label(view: &ViewId) -> &'static str {
    if matches!(view, ViewId::Ede | ViewId::SrcXEde) {
        "% resp"
    } else {
        "Percent"
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchViewRow {
    pub key: String,
    pub count: u64,
    pub rate: f64,
    pub share_pct: f64,
    pub latency: Option<BatchLatencyRow>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchLatencyRow {
    pub p50_ms: Option<u32>,
    pub p95_ms: Option<u32>,
    pub p99_ms: Option<u32>,
    pub max_ms: Option<u32>,
    pub unanswered: u64,
}

/// Rows for NDJSON `view` events — same ordering and values as batch tables.
#[allow(clippy::too_many_arguments)]
pub fn batch_view_rows(
    counts: &ViewCounts,
    view: &ViewId,
    limit: usize,
    total: u64,
    key_cap: usize,
    show_no_ede: bool,
    show_enrich_unknown: bool,
    display: &TableDisplay,
) -> Vec<BatchViewRow> {
    let tick_ref = display.tick_prev.as_ref();
    let ctx = RateContext {
        rate_mode: display.rate_mode,
        view_sort: display.view_sort,
        window: &display.window,
        effective_window_secs: display.effective_window_secs,
        counted_span_secs: display.counted_span_secs,
        tick_prev: tick_ref,
        tick_interval_secs: display.tick_interval_secs,
        replay_wall_secs: display.replay_wall_secs,
    };
    if view.is_latency_view() {
        let map = match view {
            ViewId::LatencyDst => &counts.latency_dst,
            ViewId::LatencySrc => &counts.latency_src,
            ViewId::LatencyQtype => &counts.latency_qtype,
            ViewId::LatencyClientAsn => &counts.latency_client_asn,
            ViewId::LatencyServerAsn => &counts.latency_server_asn,
            _ => return Vec::new(),
        };
        let mut rows: Vec<(&String, &LatencyKeyStats)> = map.iter().collect();
        rows.sort_by(|a, b| {
            b.1.hist
                .percentile(95.0)
                .cmp(&a.1.hist.percentile(95.0))
                .then_with(|| a.0.cmp(b.0))
        });
        return rows
            .into_iter()
            .take(limit)
            .map(|(key, stats)| {
                let h = &stats.hist;
                let answered = stats.response_count > 0;
                let count = stats.response_count.saturating_add(stats.unanswered);
                BatchViewRow {
                    key: key.clone(),
                    count,
                    rate: 0.0,
                    share_pct: 0.0,
                    latency: Some(BatchLatencyRow {
                        p50_ms: answered.then(|| h.percentile(50.0)),
                        p95_ms: answered.then(|| h.percentile(95.0)),
                        p99_ms: answered.then(|| h.percentile(99.0)),
                        max_ms: answered.then(|| h.max_ms()),
                        unanswered: stats.unanswered,
                    }),
                }
            })
            .collect();
    }

    let mut rows = rows_for_view(counts, view, show_no_ede, show_enrich_unknown);
    let mut rated: Vec<(String, u64, f64)> = rows
        .drain(..)
        .map(|(key, count)| {
            let rate = rate_for_row(count, &key, &ctx);
            (key, count, rate)
        })
        .collect();
    apply_view_sort(&mut rated, display.view_sort);
    let mut cap_rows: Vec<(String, u64)> = rated.iter().map(|(k, c, _)| (k.clone(), *c)).collect();
    apply_key_cap(&mut cap_rows, key_cap);
    let keep: std::collections::HashSet<String> = cap_rows.iter().map(|(k, _)| k.clone()).collect();
    rated.retain(|(k, _, _)| keep.contains(k));
    let denom = count_view_percent_denominator(view, counts, total);
    rated
        .into_iter()
        .take(limit)
        .map(|(key, count, rate)| {
            let share_pct = (count.saturating_mul(10000) / denom) as f64 / 100.0;
            BatchViewRow {
                key,
                count,
                rate,
                share_pct,
                latency: None,
            }
        })
        .collect()
}

/// `terminal_width`: when set (TUI), name column grows with the pane; when `None`, uses a fixed layout.
#[allow(clippy::too_many_arguments)]
pub fn format_batch_tables(
    counts: &ViewCounts,
    views: &[ViewId],
    limit: usize,
    total: u64,
    key_cap: usize,
    show_no_ede: bool,
    show_enrich_unknown: bool,
    terminal_width: Option<u16>,
    display: &TableDisplay,
) -> String {
    let mut out = String::new();
    let tick_ref = display.tick_prev.as_ref();
    let ctx = RateContext {
        rate_mode: display.rate_mode,
        view_sort: display.view_sort,
        window: &display.window,
        effective_window_secs: display.effective_window_secs,
        counted_span_secs: display.counted_span_secs,
        tick_prev: tick_ref,
        tick_interval_secs: display.tick_interval_secs,
        replay_wall_secs: display.replay_wall_secs,
    };
    for view in views {
        let title = view_title(view);
        let pct_basis = matches!(view, ViewId::Ede | ViewId::SrcXEde)
            .then(|| counts.responses_total)
            .filter(|&r| r > 0);
        out.push_str(&render_table_header_with_basis(
            &title, total, display, pct_basis,
        ));
        if view.is_latency_view() {
            out.push_str(&format_latency_table(counts, view, limit, terminal_width));
        } else {
            let mut rows = rows_for_view(counts, view, show_no_ede, show_enrich_unknown);
            let mut rated: Vec<(String, u64, f64)> = rows
                .drain(..)
                .map(|(key, count)| {
                    let rate = rate_for_row(count, &key, &ctx);
                    (key, count, rate)
                })
                .collect();
            apply_view_sort(&mut rated, display.view_sort);
            let mut cap_rows: Vec<(String, u64)> =
                rated.iter().map(|(k, c, _)| (k.clone(), *c)).collect();
            apply_key_cap(&mut cap_rows, key_cap);
            let keep: std::collections::HashSet<String> =
                cap_rows.iter().map(|(k, _)| k.clone()).collect();
            rated.retain(|(k, _, _)| keep.contains(k));
            let (name_w, count_w, rate_w, pct_w) =
                count_table_layout(&rated, limit, terminal_width);
            let pct_label = count_view_percent_column_label(view);
            out.push_str(&format_count_table_header(
                name_w, count_w, rate_w, pct_w, pct_label,
            ));
            let denom = count_view_percent_denominator(view, counts, total);
            for (key, count, rate) in rated.iter().take(limit) {
                let pct = (count.saturating_mul(10000) / denom) as f64 / 100.0;
                let key_disp = truncate_key_left(key, name_w);
                let pct_s = format!("{pct:.2}%");
                let rate_s = format_rate_value(*rate);
                out.push_str(&format!(
                    "  {:<name_w$} {:>count_w$} {:>rate_w$} {:>pct_w$}\n",
                    key_disp, count, rate_s, pct_s
                ));
            }
        }
        out.push('\n');
    }
    out
}

const TABLE_INDENT: usize = 2;
const COL_GAP: usize = 1;
const MIN_NAME_COL: usize = 4;
const PCT_COL_WIDTH: usize = 7; // "100.00%" and header "Percent"
const RATE_COL_WIDTH: usize = 8; // header "Rate"
const FIXED_NAME_WIDTH: usize = 36;

/// Name column hugs content; Count, Rate, and Percent sit to its right. Terminal width caps name only.
fn count_table_layout(
    rows: &[(String, u64, f64)],
    limit: usize,
    terminal_width: Option<u16>,
) -> (usize, usize, usize, usize) {
    let sample = rows.iter().take(limit);
    let count_w = sample
        .clone()
        .map(|(_, c, _)| c.to_string().len())
        .max()
        .unwrap_or(1)
        .max("Count".len());
    let rate_w = sample
        .clone()
        .map(|(_, _, r)| format_rate_value(*r).len())
        .max()
        .unwrap_or(1)
        .max(RATE_COL_WIDTH)
        .max("Rate".len());
    let pct_w = PCT_COL_WIDTH;

    let natural_name_w = sample
        .map(|(k, _, _)| k.chars().count())
        .max()
        .unwrap_or(MIN_NAME_COL)
        .max("Name".len());

    let name_w = match terminal_width {
        None => FIXED_NAME_WIDTH,
        Some(tw) => {
            let tw = usize::from(tw);
            let max_name = tw.saturating_sub(
                TABLE_INDENT + COL_GAP + count_w + COL_GAP + rate_w + COL_GAP + pct_w,
            );
            if max_name == 0 {
                return (1, count_w, rate_w, pct_w);
            }
            let mut name_w = natural_name_w.min(max_name);
            if name_w < MIN_NAME_COL && max_name >= MIN_NAME_COL {
                name_w = MIN_NAME_COL;
            }
            name_w = name_w.max(1);
            while name_w > 1 && row_char_width(name_w, count_w, rate_w, pct_w) > tw {
                name_w -= 1;
            }
            name_w
        }
    };

    (name_w, count_w, rate_w, pct_w)
}

fn row_char_width(name_w: usize, count_w: usize, rate_w: usize, pct_w: usize) -> usize {
    TABLE_INDENT + name_w + COL_GAP + count_w + COL_GAP + rate_w + COL_GAP + pct_w
}

fn format_count_table_header(
    name_w: usize,
    count_w: usize,
    rate_w: usize,
    pct_w: usize,
    pct_label: &str,
) -> String {
    format!(
        "  {:<name_w$} {:>count_w$} {:>rate_w$} {:>pct_w$}\n",
        "Name", "Count", "Rate", pct_label
    )
}

/// Drop leading labels; prefix `…` when truncated.
pub fn truncate_key_left(name: &str, max_chars: usize) -> String {
    let n = name.chars().count();
    if n <= max_chars {
        return name.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let tail_len = max_chars - 1;
    let tail: String = name.chars().skip(n.saturating_sub(tail_len)).collect();
    format!("…{tail}")
}

fn view_title(view: &ViewId) -> String {
    match view {
        ViewId::Sources => "Sources".into(),
        ViewId::Destinations => "Destinations".into(),
        ViewId::Qtype => "Qtype".into(),
        ViewId::Rcode => "Rcode".into(),
        ViewId::Opcode => "Opcode".into(),
        ViewId::QnameLevel(n) => format!("QName level {n}"),
        ViewId::SrcXQname(n) => format!("Source × qname level {n}"),
        ViewId::Ede => "EDE codes".into(),
        ViewId::SrcXEde => "Source × EDE".into(),
        ViewId::Interface => "Interfaces".into(),
        ViewId::Vlan => "VLAN".into(),
        ViewId::Transport => "Transport".into(),
        ViewId::LatencyDst => "Latency by destination".into(),
        ViewId::LatencySrc => "Latency by source".into(),
        ViewId::LatencyQtype => "Latency by qtype".into(),
        ViewId::LatencyClientAsn => "Latency by client ASN".into(),
        ViewId::LatencyServerAsn => "Latency by server ASN".into(),
        ViewId::ClientAsn => "Client ASN".into(),
        ViewId::ServerAsn => "Server ASN".into(),
        ViewId::ClientCountry => "Client country".into(),
        ViewId::ServerCountry => "Server country".into(),
        ViewId::ClientCity => "Client city".into(),
        ViewId::ServerCity => "Server city".into(),
        ViewId::Group(name) => format!("Client group ({name})"),
    }
}

/// Live TUI: when the active view needs responses (or pairing) that the session filter excludes.
pub fn live_view_population_notice(
    view: &ViewId,
    qr: QrSelection,
    pairing_enabled: bool,
    show_missing_rows: bool,
) -> Option<String> {
    if view.is_latency_view() && !pairing_enabled {
        return Some(
            "Latency views need query/response pairing.\n\n\
             Pairing is off. Restart with +pairing=on.\n\
             Press c for session config.\n"
                .into(),
        );
    }
    if !view.uses_response_population() {
        return None;
    }

    if qr == QrSelection::Query {
        let lead = if matches!(view, ViewId::Ede | ViewId::SrcXEde) {
            "EDE codes are carried on DNS responses"
        } else {
            "This view counts DNS responses"
        };
        let u_hint = if show_missing_rows {
            "Show missing rows (U): on — a \"no EDE\" row will appear in the table below once responses are counted.\n"
        } else {
            "Press U to show a \"no EDE\" row for responses without EDE (after +qr includes responses).\n"
        };
        return Some(format!(
            "{lead}, but views are counting queries only (qr=query).\n\n\
             Restart flux watch with +qr=response or +qr=both to include responses.\n\
             When +qr is omitted, flux defaults to queries only.\n\
             Press c to confirm qr.\n\
             {u_hint}"
        ));
    }
    None
}

pub fn format_live_view_notice(
    view: &ViewId,
    body: &str,
    total: u64,
    display: &TableDisplay,
) -> String {
    let title = view_title(view);
    let mut out = render_table_header(&title, total, display);
    out.push_str("  ---\n");
    for line in body.lines() {
        out.push_str("  ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("  ---\n");
    out
}

fn format_latency_table(
    counts: &ViewCounts,
    view: &ViewId,
    limit: usize,
    terminal_width: Option<u16>,
) -> String {
    let key_w = terminal_width
        .map(|w| usize::from(w.max(80)).saturating_sub(2 + 7 + 4 * (LATENCY_CELL_W + 1) + 7))
        .unwrap_or(24)
        .max(12);
    let map = match view {
        ViewId::LatencyDst => &counts.latency_dst,
        ViewId::LatencySrc => &counts.latency_src,
        ViewId::LatencyQtype => &counts.latency_qtype,
        ViewId::LatencyClientAsn => &counts.latency_client_asn,
        ViewId::LatencyServerAsn => &counts.latency_server_asn,
        _ => return String::new(),
    };
    let mut rows: Vec<(&String, &LatencyKeyStats)> = map.iter().collect();
    rows.sort_by(|a, b| {
        b.1.hist
            .percentile(95.0)
            .cmp(&a.1.hist.percentile(95.0))
            .then_with(|| a.0.cmp(b.0))
    });
    let w = LATENCY_CELL_W;
    let mut out = format!(
        "  {:<key_w$} {:>6} {:>w$} {:>w$} {:>w$} {:>w$} {:>6}\n",
        "key", "count", "p50", "p95", "p99", "max", "unans"
    );
    for (key, stats) in rows.iter().take(limit) {
        let h = &stats.hist;
        let answered = stats.response_count > 0;
        let cell = |ms: u32| latency_ms_cell(answered.then_some(ms));
        let key_disp = truncate_key_left(key, key_w);
        out.push_str(&format!(
            "  {:<key_w$} {:>6} {} {} {} {} {:>6}\n",
            key_disp,
            stats.response_count.saturating_add(stats.unanswered),
            cell(h.percentile(50.0)),
            cell(h.percentile(95.0)),
            cell(h.percentile(99.0)),
            cell(h.max_ms()),
            stats.unanswered,
        ));
    }
    out
}

const LATENCY_CELL_W: usize = 9;

/// Right-aligned latency cell; `None` (no responses for the key) renders as a dash rather
/// than a misleading `0ms`.
fn latency_ms_cell(ms: Option<u32>) -> String {
    let w = LATENCY_CELL_W;
    match ms {
        Some(ms) => format!("{:>w$}", format!("{ms}ms")),
        None => format!("{:>w$}", "-"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn latency_counts() -> ViewCounts {
        let mut c = ViewCounts::default();
        let mut answered = LatencyKeyStats::default();
        for ms in [12, 987, 1000] {
            answered.hist.record(ms);
            answered.response_count += 1;
        }
        c.latency_dst.insert("192.0.2.53".into(), answered);
        let silent = LatencyKeyStats {
            unanswered: 20,
            ..LatencyKeyStats::default()
        };
        c.latency_dst.insert("192.0.2.99".into(), silent);
        c
    }

    #[test]
    fn ede_percent_uses_response_denominator_when_qr_includes_queries() {
        let counts = ViewCounts {
            responses_total: 24,
            responses_with_ede: 0,
            ..ViewCounts::default()
        };
        let display = TableDisplay::default();
        let out = format_batch_tables(
            &counts,
            &[ViewId::Ede],
            10,
            48,
            50,
            true,
            false,
            None,
            &display,
        );
        assert!(out.contains("% of 24 responses"), "{out}");
        assert!(out.contains("no EDE"), "{out}");
        assert!(out.contains("100.00%"), "expected 24/24 responses: {out}");
        assert!(
            !out.contains("50.00%"),
            "should not divide by matched message total: {out}"
        );
    }

    #[test]
    fn population_notice_for_ede_under_query_qr() {
        use crate::filter::QrSelection;

        assert!(
            live_view_population_notice(&ViewId::Ede, QrSelection::Query, false, false).is_some()
        );
        assert!(
            live_view_population_notice(&ViewId::Ede, QrSelection::Response, false, false)
                .is_none()
        );
        let on =
            live_view_population_notice(&ViewId::Ede, QrSelection::Query, false, true).unwrap();
        assert!(on.contains("Show missing rows (U): on"));
    }

    #[test]
    fn population_notice_for_latency_when_pairing_off() {
        use crate::filter::QrSelection;

        assert!(
            live_view_population_notice(&ViewId::LatencyDst, QrSelection::Response, false, false)
                .is_some()
        );
    }

    #[test]
    fn latency_headers_align_with_values() {
        let view = ViewId::LatencyDst;
        let out = format_latency_table(&latency_counts(), &view, 10, None);
        let mut lines = out.lines();
        let header = lines.next().unwrap();
        for row in lines {
            assert_eq!(row.chars().count(), header.chars().count(), "{out}");
        }
        let row = out.lines().find(|l| l.contains("192.0.2.53")).unwrap();
        let end_of = |line: &str, tok: &str| line.find(tok).unwrap() + tok.len();
        assert_eq!(end_of(header, "max"), end_of(row, "1000ms"), "{out}");
    }

    #[test]
    fn latency_without_responses_shows_dash() {
        let view = ViewId::LatencyDst;
        let out = format_latency_table(&latency_counts(), &view, 10, None);
        let row = out.lines().find(|l| l.contains("192.0.2.99")).unwrap();
        assert!(!row.contains("0ms"), "{row}");
        let cols: Vec<_> = row.split_whitespace().collect();
        assert_eq!(
            cols,
            ["192.0.2.99", "20", "-", "-", "-", "-", "20"],
            "{row}"
        );
    }
    use crate::options::{RateMode, ViewSort, WindowMode};
    use crate::view::snapshot::ViewCounts;

    fn default_display() -> TableDisplay {
        TableDisplay {
            window: WindowMode::Seconds(30),
            effective_window_secs: Some(30),
            ..TableDisplay::default()
        }
    }

    #[test]
    fn batch_output_stable() {
        let c = ViewCounts::default();
        let d = default_display();
        let a = format_batch_tables(&c, &[ViewId::Sources], 10, 0, 50, false, false, None, &d);
        let b = format_batch_tables(&c, &[ViewId::Sources], 10, 0, 50, false, false, None, &d);
        assert_eq!(a, b);
    }

    #[test]
    fn rate_column_window_average() {
        let mut c = ViewCounts::default();
        c.sources.insert("10.0.0.1".into(), 300);
        let d = TableDisplay {
            rate_mode: RateMode::Window,
            window: WindowMode::Seconds(30),
            effective_window_secs: Some(30),
            ..TableDisplay::default()
        };
        let out = format_batch_tables(&c, &[ViewId::Sources], 10, 300, 50, false, false, None, &d);
        assert!(out.contains("Rate"));
        assert!(out.contains("10.0"));
        assert!(out.contains("+rate=window"));
    }

    #[test]
    fn count_columns_hug_short_names() {
        let mut c = ViewCounts::default();
        c.sources.insert("a.com".into(), 5);
        let d = default_display();
        let out = format_batch_tables(
            &c,
            &[ViewId::Sources],
            10,
            5,
            50,
            false,
            false,
            Some(120),
            &d,
        );
        let row = out.lines().find(|l| l.contains("a.com")).expect("row");
        assert!(
            row.chars().count() < 40,
            "count/rate/percent should sit near name: {row:?}"
        );
    }

    #[test]
    fn narrow_terminal_keeps_count_rate_and_percent_visible() {
        let mut c = ViewCounts::default();
        c.sources
            .insert("averylonglabel.another.example.com".into(), 42);
        let tw = 44u16;
        let d = default_display();
        let out = format_batch_tables(
            &c,
            &[ViewId::Sources],
            10,
            42,
            80,
            false,
            false,
            Some(tw),
            &d,
        );
        let row = out
            .lines()
            .find(|l| l.starts_with("  ") && (l.contains('…') || l.contains(".com")))
            .expect("data row");
        assert!(row.contains("42"));
        assert!(row.contains('%'));
        let width = row.chars().count();
        assert!(
            width <= tw as usize,
            "row {:?} is {width} cols, pane is {tw}",
            row
        );
    }

    #[test]
    fn truncate_long_qname_from_left() {
        let name = "averylonglabel.another.example.com";
        assert_eq!(truncate_key_left(name, 20), "…another.example.com");
        assert_eq!(truncate_key_left("short", 10), "short");
    }

    #[test]
    fn sort_by_rate_reorders_output() {
        let mut c = ViewCounts::default();
        c.sources.insert("slow".into(), 10);
        c.sources.insert("burst".into(), 100);
        let d = TableDisplay {
            view_sort: ViewSort::Rate,
            window: WindowMode::Seconds(10),
            effective_window_secs: Some(10),
            ..TableDisplay::default()
        };
        let out = format_batch_tables(&c, &[ViewId::Sources], 10, 110, 50, false, false, None, &d);
        let data: Vec<_> = out
            .lines()
            .filter(|l| l.starts_with("  ") && !l.contains("Name"))
            .collect();
        assert_eq!(data.len(), 2);
        assert!(
            data[0].contains("burst"),
            "rate sort should list higher QPS first: {:?}",
            data
        );
    }

    #[test]
    fn tick_mode_differs_from_window_on_batch() {
        let mut c = ViewCounts::default();
        c.sources.insert("x".into(), 60);
        let window_d = TableDisplay {
            rate_mode: RateMode::Window,
            window: WindowMode::Seconds(30),
            effective_window_secs: Some(30),
            ..TableDisplay::default()
        };
        let tick_d = TableDisplay {
            rate_mode: RateMode::Tick,
            window: WindowMode::Seconds(30),
            effective_window_secs: Some(30),
            replay_wall_secs: Some(6.0),
            ..TableDisplay::default()
        };
        let w = format_batch_tables(
            &c,
            &[ViewId::Sources],
            5,
            60,
            50,
            false,
            false,
            None,
            &window_d,
        );
        let t = format_batch_tables(
            &c,
            &[ViewId::Sources],
            5,
            60,
            50,
            false,
            false,
            None,
            &tick_d,
        );
        assert_ne!(w, t);
    }
}
