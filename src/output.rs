//! Output (every format goes through `finding_view`, which does the masking).

use std::sync::atomic::Ordering;

use crate::rules::{Severity, CONTEXT_WIDTH};
use crate::scan::Finding;
use crate::util::{fmt_float2, mask, round2, sanitize};
use crate::walk::Stats;

pub struct FindingView {
    pub severity: Severity,
    pub rule_id: String,
    pub rule: String,
    pub path: String,
    pub line: Option<usize>,
    pub value: String,
    pub context: String,
    pub entropy: Option<f64>,
    pub masked: bool,
}

/// The only way a Finding is turned into printable data. Masks unless `raw`.
pub fn finding_view(f: &Finding, raw: bool) -> FindingView {
    let value = match &f.label {
        Some(label) => label.clone(),
        None => {
            if raw {
                f.secret.clone()
            } else {
                mask(&f.secret)
            }
        }
    };

    let mut ctx = f.context.clone();
    if !raw {
        let mut all: Vec<String> = f.line_secrets.clone();
        if !f.secret.is_empty() {
            all.push(f.secret.clone());
        }
        let mut uniq: Vec<String> = Vec::new();
        for s in all {
            if !s.is_empty() && !uniq.contains(&s) {
                uniq.push(s);
            }
        }
        uniq.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
        for s in uniq {
            ctx = ctx.replace(&s, &mask(&s));
        }
    }
    ctx = sanitize(&ctx);
    let ctx_chars: Vec<char> = ctx.chars().collect();
    if ctx_chars.len() > CONTEXT_WIDTH {
        let chars_len = ctx_chars.len();
        let pos: Option<usize> = if f.label.is_none() {
            ctx.find(&value).map(|b| ctx[..b].chars().count())
        } else {
            Some(0)
        };
        let start = match pos {
            Some(p) => {
                let a = p as isize - (CONTEXT_WIDTH / 3) as isize;
                let b = chars_len as isize - CONTEXT_WIDTH as isize;
                a.min(b).max(0) as usize
            }
            None => 0,
        };
        let slice: String = ctx_chars[start..start + CONTEXT_WIDTH].iter().collect();
        ctx = format!("{}{}...", if start > 0 { "..." } else { "" }, slice);
    }
    FindingView {
        severity: f.severity,
        rule_id: f.rule_id.clone(),
        rule: f.rule_name.clone(),
        path: sanitize(&f.path),
        line: if f.line == 0 { None } else { Some(f.line) },
        value: sanitize(&value),
        context: ctx.trim().to_string(),
        entropy: f.entropy.map(round2),
        masked: !raw,
    }
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

// ---------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------

fn severity_color(sev: Severity) -> &'static str {
    match sev {
        Severity::High => "\x1b[1;31m",
        Severity::Med => "\x1b[33m",
        Severity::Low => "\x1b[36m",
    }
}

pub const RESET: &str = "\x1b[0m";

pub fn location(v: &FindingView) -> String {
    match v.line {
        Some(l) => format!("{}:{}", v.path, l),
        None => v.path.clone(),
    }
}

fn cut(text: &str, width: usize, left: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return text.to_string();
    }
    if width <= 3 {
        return chars[..width].iter().collect();
    }
    if left {
        let mut s = String::from("...");
        s.extend(&chars[chars.len() - (width - 3)..]);
        s
    } else {
        let mut s: String = chars[..width - 3].iter().collect();
        s.push_str("...");
        s
    }
}

fn ljust(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(width - len))
    }
}

pub fn format_table(views: &[FindingView], color: bool, width: usize, raw: bool) -> String {
    let headers = [
        "SEVERITY",
        "RULE",
        "FILE:LINE",
        if raw { "RAW VALUE" } else { "MASKED VALUE" },
        "CONTEXT",
    ];
    let rows: Vec<[String; 5]> = views
        .iter()
        .map(|v| {
            [
                v.severity.as_str().to_uppercase(),
                v.rule_id.clone(),
                location(v),
                v.value.clone(),
                v.context.clone(),
            ]
        })
        .collect();
    let caps = [8usize, 24, 60, 44];
    let mut widths = [0usize; 4];
    for c in 0..4 {
        let mut m = headers[c].chars().count();
        for r in &rows {
            m = m.max(r[c].chars().count());
        }
        widths[c] = m.min(caps[c]);
    }
    let ctx_w = width
        .saturating_sub(widths.iter().sum::<usize>() + 3 * 4)
        .max(20);
    let all_widths = [widths[0], widths[1], widths[2], widths[3], ctx_w];

    let header_line: String = headers
        .iter()
        .zip(all_widths.iter())
        .map(|(h, w)| ljust(h, *w))
        .collect::<Vec<_>>()
        .join(" | ");
    let mut out = vec![header_line.trim_end().to_string()];
    out.push(
        all_widths
            .iter()
            .map(|w| "-".repeat(*w))
            .collect::<Vec<_>>()
            .join("-+-"),
    );
    for (r, v) in rows.iter().zip(views.iter()) {
        let mut cells = [
            ljust(&cut(&r[0], widths[0], false), widths[0]),
            ljust(&cut(&r[1], widths[1], false), widths[1]),
            ljust(&cut(&r[2], widths[2], true), widths[2]),
            ljust(&cut(&r[3], widths[3], false), widths[3]),
            cut(&r[4], ctx_w, false),
        ];
        if color {
            cells[0] = format!("{}{}{}", severity_color(v.severity), cells[0], RESET);
        }
        out.push(cells.join(" | ").trim_end().to_string());
    }
    out.join("\n")
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

fn md_escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "'")
}

pub fn format_markdown(views: &[FindingView]) -> String {
    let mut out = vec![
        "| Severity | Rule | File:Line | Value | Context |".to_string(),
        "|---|---|---|---|---|".to_string(),
    ];
    for v in views {
        out.push(format!(
            "| {} | {} | `{}` | `{}` | `{}` |",
            v.severity.as_str().to_uppercase(),
            md_escape(&v.rule_id),
            md_escape(&location(v)),
            md_escape(&v.value),
            md_escape(&v.context)
        ));
    }
    out.join("\n")
}

// ---------------------------------------------------------------------------
// JSON (stable key order, hand-rolled writer)
// ---------------------------------------------------------------------------

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_json(views: &[FindingView]) -> String {
    if views.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for (i, v) in views.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!(
            "    \"severity\": {},\n",
            json_str(v.severity.as_str())
        ));
        out.push_str(&format!("    \"rule_id\": {},\n", json_str(&v.rule_id)));
        out.push_str(&format!("    \"rule\": {},\n", json_str(&v.rule)));
        out.push_str(&format!("    \"path\": {},\n", json_str(&v.path)));
        match v.line {
            Some(l) => out.push_str(&format!("    \"line\": {},\n", l)),
            None => out.push_str("    \"line\": null,\n"),
        }
        out.push_str(&format!("    \"value\": {},\n", json_str(&v.value)));
        out.push_str(&format!("    \"context\": {},\n", json_str(&v.context)));
        match v.entropy {
            Some(e) => out.push_str(&format!("    \"entropy\": {},\n", fmt_float2(e))),
            None => out.push_str("    \"entropy\": null,\n"),
        }
        out.push_str(&format!("    \"masked\": {}\n", v.masked));
        if i + 1 < views.len() {
            out.push_str("  },\n");
        } else {
            out.push_str("  }\n");
        }
    }
    out.push(']');
    out
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

pub fn summary_counts(findings: &[Finding]) -> (usize, usize, usize) {
    let (mut high, mut med, mut low) = (0usize, 0usize, 0usize);
    for f in findings {
        match f.severity {
            Severity::High => high += 1,
            Severity::Med => med += 1,
            Severity::Low => low += 1,
        }
    }
    (high, med, low)
}

pub fn format_summary(stats: &Stats, findings: &[Finding], elapsed: f64) -> String {
    let (high, med, low) = summary_counts(findings);
    let scanned = stats.scanned.load(Ordering::Relaxed);
    let binary = stats.binary.load(Ordering::Relaxed);
    let size = stats.size.load(Ordering::Relaxed);
    let by_type = stats.type_.load(Ordering::Relaxed);
    let perm = stats.perm.load(Ordering::Relaxed);
    let error = stats.error.load(Ordering::Relaxed);
    let skipped = format!("{} binary, {} too large, {} by type", binary, size, by_type);
    let errors = format!("{} permission denied, {} other errors", perm, error);
    format!(
        "Scanned {} files in {:.2}s (skipped: {}; {})\nFindings: {} high, {} med, {} low",
        scanned, elapsed, skipped, errors, high, med, low
    )
}
