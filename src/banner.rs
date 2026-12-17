//! ASCII-art banner for interactive runs.

use crate::output::RESET;
use crate::{ETHICS, VERSION};

const LOGO: [&str; 6] = [
    r"                    _",
    r"  ___ _ __ ___  __| |_____      _____  ___ _ __",
    r" / __| '__/ _ \/ _` / __\ \ /\ / / _ \/ _ \ '_ \ ",
    r"| (__| | |  __/ (_| \__ \\ V  V /  __/  __/ |_) |",
    r" \___|_|  \___|\__,_|___/ \_/\_/ \___|\___| .__/",
    r"                                          |_|",
];
const KEY: [&str; 6] = [
    "",
    "     .--.",
    "    /.-. '----------.",
    "    \\'-' .--\"--\"\"-\"-'",
    "     '--'",
    "",
];
const LOGO_WIDTH: usize = 50;

/// Greedy word wrap (like Python's `textwrap.wrap`): keeps internal runs of
/// whitespace on a line, drops whitespace at line breaks, breaks long words.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let chars: Vec<char> = text
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let ws_start = i;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let ws_len = i - ws_start;
        let w_start = i;
        while i < chars.len() && !chars[i].is_whitespace() {
            i += 1;
        }
        if w_start == i {
            break; // trailing whitespace only
        }
        let word: String = chars[w_start..i].iter().collect();
        let wlen = word.chars().count();
        let sep = if cur_len == 0 { 0 } else { ws_len };
        if cur_len + sep + wlen <= width {
            if sep > 0 {
                cur.push_str(&" ".repeat(sep));
            }
            cur.push_str(&word);
            cur_len += sep + wlen;
            continue;
        }
        if cur_len > 0 {
            lines.push(std::mem::take(&mut cur));
        }
        // place the word at line start, breaking if it is longer than the line
        let wchars: Vec<char> = word.chars().collect();
        if wlen <= width {
            cur = word;
            cur_len = wlen;
        } else {
            let mut idx = 0;
            while wchars.len() - idx > width {
                lines.push(wchars[idx..idx + width].iter().collect());
                idx += width;
            }
            cur = wchars[idx..].iter().collect();
            cur_len = wchars.len() - idx;
        }
    }
    if cur_len > 0 {
        lines.push(cur);
    }
    lines
}

fn ljust(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(width - len))
    }
}

/// ASCII-art banner for interactive runs. Falls back to one line on narrow terminals.
pub fn render_banner(color: bool, width: usize, raw: bool) -> String {
    let c = |code: &str, s: &str| -> String {
        if color && !s.trim().is_empty() {
            format!("\x1b[{}m{}{}", code, s, RESET)
        } else {
            s.to_string()
        }
    };
    let mode = if raw {
        "RAW MODE: secrets are NOT masked"
    } else {
        "secrets masked by default"
    };
    let tagline = format!("local credential hunter  v{}  |  {}", VERSION, mode);
    let text_width = width.saturating_sub(2).max(20);
    let mut notes: Vec<(&str, String)> = wrap(&tagline, text_width)
        .into_iter()
        .map(|part| (if raw { "1;31" } else { "2" }, part))
        .collect();
    for part in wrap(ETHICS, text_width) {
        notes.push(("33", part));
    }
    let footer: Vec<String> = notes
        .iter()
        .map(|(code, part)| format!("  {}", c(code, part)))
        .collect();

    if width < LOGO_WIDTH + 2 {
        let mut lines = vec![format!("  {}", c("1;36", "credsweep"))];
        lines.extend(footer);
        return format!("{}\n", lines.join("\n"));
    }
    let max_key = KEY.iter().map(|k| k.chars().count()).max().unwrap_or(0);
    let show_key = width >= LOGO_WIDTH + max_key + 2;
    let mut lines: Vec<String> = Vec::new();
    for (logo, key) in LOGO.iter().zip(KEY.iter()) {
        let logo_part = if show_key && !key.is_empty() {
            ljust(logo, LOGO_WIDTH)
        } else {
            logo.to_string()
        };
        let mut line = c("1;36", &logo_part);
        if show_key {
            line.push_str(&c("33", key));
        }
        lines.push(line.trim_end().to_string());
    }
    lines.extend(footer);
    format!("{}\n", lines.join("\n"))
}
