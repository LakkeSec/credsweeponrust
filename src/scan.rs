//! Content scanning: rule application, per-file scanning.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;

use crate::keys::{describe_private_key, describe_putty_key};
use crate::rules::{
    is_high_value, match_file_rule, Rule, RuleKind, Severity, BINARY_SNIFF_BYTES, CODE_EXTENSIONS,
    CONTEXT_WINDOW, DEFAULT_ENTROPY, DEFAULT_MAX_SIZE_MB, RULES, SKIP_EXTENSIONS,
    VIM_SWAP_EXTENSIONS,
};
use crate::util::{
    basename, ext_lower, fnmatch, is_placeholder, looks_like_identifier, shannon_entropy,
    splitlines, strip_quotes,
};

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub rule_id: String,
    pub rule_name: String,
    pub path: String,
    pub line: usize, // 1-based; 0 = whole file
    pub secret: String,
    pub context: String,
    pub label: Option<String>,
    pub entropy: Option<f64>,
    pub line_secrets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FileResult {
    pub path: String,
    pub status: &'static str, // scanned | binary | size | type | special | perm | error
    pub findings: Vec<Finding>,
}

impl FileResult {
    fn new(path: &str, status: &'static str) -> Self {
        FileResult {
            path: path.to_string(),
            status,
            findings: Vec::new(),
        }
    }
}

pub struct Config {
    pub max_bytes: u64,
    pub entropy_min: f64,
    pub include_hidden: bool,
    pub follow_symlinks: bool,
    pub excludes: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_bytes: (DEFAULT_MAX_SIZE_MB * 1024.0 * 1024.0) as u64,
            entropy_min: DEFAULT_ENTROPY,
            include_hidden: true,
            follow_symlinks: false,
            excludes: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Rule application
// ---------------------------------------------------------------------------

fn lines_with(lower: &[String], keywords: &[&str]) -> HashSet<usize> {
    let mut out = HashSet::new();
    for kw in keywords {
        for (i, line) in lower.iter().enumerate() {
            if line.contains(kw) {
                out.insert(i);
            }
        }
    }
    out
}

fn near(hits: &HashSet<usize>, n: usize) -> HashSet<usize> {
    let mut out = HashSet::new();
    for &i in hits {
        let lo = i.saturating_sub(CONTEXT_WINDOW);
        let hi = (i + CONTEXT_WINDOW + 1).min(n);
        for k in lo..hi {
            out.insert(k);
        }
    }
    out
}

fn overlaps(span: (usize, usize), spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| span.0 < e && s < span.1)
}

fn pem_end(lower: &[String], start: usize) -> usize {
    let stop = (start + crate::rules::MAX_KEY_LINES).min(lower.len());
    for (j, line) in lower.iter().enumerate().take(stop).skip(start + 1) {
        if line.contains("-----end ") {
            return j;
        }
    }
    start
}

/// Run every content rule over `lines` (the contents of `path`).
pub fn apply_rules(lines: &[String], path: &str, entropy_min: f64) -> Vec<Finding> {
    let base = basename(path);
    let is_code = CODE_EXTENSIONS.contains(&ext_lower(path).as_str());
    let rules: Vec<&Rule> = RULES
        .iter()
        .filter(|r| r.file_globs.is_empty() || r.file_globs.iter().any(|g| fnmatch(base, g)))
        .collect();
    let n = lines.len();
    let lower: Vec<String> = lines.iter().map(|l| l.to_lowercase()).collect();

    // Candidate lines per rule: lines containing a prefilter keyword, restricted
    // to lines near a context keyword. Rules with no hits are dropped.
    let mut per_line: HashMap<usize, Vec<&Rule>> = HashMap::new();
    for rule in &rules {
        let mut cand: Option<HashSet<usize>> = None; // None = every line
        if !rule.prefilter.is_empty() {
            cand = Some(lines_with(&lower, rule.prefilter));
        }
        if !rule.context_keywords.is_empty() {
            let near_set = near(&lines_with(&lower, rule.context_keywords), n);
            cand = Some(match cand {
                None => near_set,
                Some(c) => c.intersection(&near_set).cloned().collect(),
            });
        }
        match cand {
            None => {
                for i in 0..n {
                    per_line.entry(i).or_default().push(*rule);
                }
            }
            Some(set) => {
                for i in set {
                    per_line.entry(i).or_default().push(*rule);
                }
            }
        }
    }
    let pem_lines = lines_with(&lower, &["-----begin "]);
    let mut todo: BTreeSet<usize> = per_line.keys().cloned().collect();
    todo.extend(pem_lines);
    if per_line.is_empty() {
        return Vec::new();
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut skip_until: isize = -1;
    for i in todo {
        if (i as isize) <= skip_until {
            continue; // inside a PEM body
        }
        let line = &lines[i];
        let mut secret_spans: Vec<(usize, usize)> = Vec::new();
        let mut full_spans: Vec<(usize, usize)> = Vec::new();
        let mut line_findings: Vec<Finding> = Vec::new();
        if let Some(rules_here) = per_line.get(&i) {
            for rule in rules_here {
                for caps_res in rule.regex.captures_iter(line) {
                    let caps = match caps_res {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    let full = match caps.get(0) {
                        Some(m) => m,
                        None => continue,
                    };
                    let s_match = caps.name("s");
                    let span = match s_match {
                        Some(m) => (m.start(), m.end()),
                        None => (full.start(), full.end()),
                    };
                    if overlaps(span, &secret_spans)
                        || (rule.generic && overlaps(span, &full_spans))
                    {
                        continue;
                    }
                    let raw = match s_match {
                        Some(m) => m.as_str().to_string(),
                        None => full.as_str().to_string(),
                    };
                    if let Some((mut finding, key_end)) =
                        evaluate(rule, &caps, &raw, lines, i, path, is_code, entropy_min)
                    {
                        skip_until = skip_until.max(key_end);
                        secret_spans.push(span);
                        full_spans.push((full.start(), full.end()));
                        finding.line_secrets = Vec::new();
                        line_findings.push(finding);
                    }
                }
            }
        }
        let secrets: Vec<String> = line_findings
            .iter()
            .filter(|f| !f.secret.is_empty())
            .map(|f| f.secret.clone())
            .collect();
        for mut f in line_findings {
            f.line_secrets = secrets.clone();
            findings.push(f);
        }
        if lower[i].contains("-----begin ") && !lower[i].contains("private key") {
            skip_until = skip_until.max(pem_end(&lower, i) as isize);
        }
    }
    findings
}

/// Judge one regex match. Returns (finding, last line index of a key body or -1).
#[allow(clippy::too_many_arguments)]
fn evaluate(
    rule: &Rule,
    caps: &fancy_regex::Captures,
    raw: &str,
    lines: &[String],
    i: usize,
    path: &str,
    is_code: bool,
    entropy_min: f64,
) -> Option<(Finding, isize)> {
    let full_match = caps.get(0)?.as_str().to_string();
    let base = Finding {
        severity: rule.severity,
        rule_id: rule.id.to_string(),
        rule_name: rule.name.to_string(),
        path: path.to_string(),
        line: i + 1,
        secret: String::new(),
        context: String::new(),
        label: None,
        entropy: None,
        line_secrets: Vec::new(),
    };
    match rule.kind {
        RuleKind::PrivateKey => {
            let match_end = caps.get(0)?.end();
            let (label, end, encrypted) = describe_private_key(raw, lines, i, match_end);
            let severity = if encrypted {
                Severity::Med
            } else {
                rule.severity
            };
            let f = Finding {
                severity,
                context: full_match,
                label: Some(label),
                ..base
            };
            Some((f, if end > i { end as isize } else { -1 }))
        }
        RuleKind::PuttyKey => {
            let (label, encrypted) = describe_putty_key(raw, lines, i);
            let severity = if encrypted {
                Severity::Med
            } else {
                rule.severity
            };
            let f = Finding {
                severity,
                context: full_match.trim().to_string(),
                label: Some(label),
                ..base
            };
            Some((f, -1))
        }
        RuleKind::Secret => {
            let raw_trim = raw.trim();
            let value = strip_quotes(raw_trim);
            let quoted = value != raw_trim;
            if is_placeholder(&value, rule.strict || rule.generic) {
                return None;
            }
            if rule.generic {
                if is_code && !quoted {
                    return None; // `password = get_password()` is code, not a literal
                }
                if looks_like_identifier(&value, &full_match) {
                    return None;
                }
            }
            let ent = shannon_entropy(&value);
            if let Some(min) = rule.entropy_min {
                if ent < min {
                    return None;
                }
            }
            let mut severity = rule.severity;
            if rule.generic && ent < entropy_min {
                severity = Severity::Low;
            }
            let f = Finding {
                severity,
                secret: value,
                context: lines[i].clone(),
                entropy: Some(ent),
                ..base
            };
            Some((f, -1))
        }
    }
}

/// Convenience wrapper for tests and library use.
pub fn scan_text(text: &str, path: &str, entropy_min: f64) -> Vec<Finding> {
    apply_rules(&splitlines(text), path, entropy_min)
}

// ---------------------------------------------------------------------------
// File scanning
// ---------------------------------------------------------------------------

fn decode_utf8_ignore(mut data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    loop {
        match std::str::from_utf8(data) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                out.push_str(std::str::from_utf8(&data[..valid]).unwrap());
                match e.error_len() {
                    Some(n) => data = &data[valid + n..],
                    None => break, // truncated sequence at the end: drop it
                }
            }
        }
    }
    out
}

fn decode_utf16(data: &[u8], le: bool) -> String {
    let mut out = String::new();
    let mut i = 0;
    let mut pending: Option<u16> = None;
    while i + 1 < data.len() {
        let u = if le {
            u16::from_le_bytes([data[i], data[i + 1]])
        } else {
            u16::from_be_bytes([data[i], data[i + 1]])
        };
        i += 2;
        if let Some(hi) = pending.take() {
            if (0xDC00..=0xDFFF).contains(&u) {
                let cp = 0x10000 + (((hi as u32 - 0xD800) << 10) | (u as u32 - 0xDC00));
                if let Some(c) = char::from_u32(cp) {
                    out.push(c);
                }
                continue;
            }
            // unpaired high surrogate: drop it and process the current unit below
        }
        if (0xD800..=0xDBFF).contains(&u) {
            pending = Some(u);
        } else if let Some(c) = char::from_u32(u as u32) {
            out.push(c);
        }
    }
    out
}

fn decode(data: &[u8]) -> String {
    if data.starts_with(&[0xff, 0xfe]) {
        return decode_utf16(&data[2..], true);
    }
    if data.starts_with(&[0xfe, 0xff]) {
        return decode_utf16(&data[2..], false);
    }
    decode_utf8_ignore(data)
}

fn read_limited(path: &str, limit: u64) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Scan one file. Never panics for I/O or decoding problems.
pub fn scan_file(path: &str, cfg: &Config) -> FileResult {
    let md = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return FileResult::new(path, "perm")
        }
        Err(_) => return FileResult::new(path, "error"),
    };
    if !md.file_type().is_file() {
        return FileResult::new(path, "special"); // FIFOs, sockets, devices: never open
    }

    if let Some(fr) = match_file_rule(path) {
        let f = Finding {
            severity: fr.severity,
            rule_id: fr.id.to_string(),
            rule_name: fr.name.to_string(),
            path: path.to_string(),
            line: 0,
            secret: String::new(),
            context: String::new(),
            label: Some("[file exists]".to_string()),
            entropy: None,
            line_secrets: Vec::new(),
        };
        return FileResult {
            path: path.to_string(),
            status: "scanned",
            findings: vec![f],
        };
    }

    let ext = ext_lower(path);
    let high_value = is_high_value(path);
    if SKIP_EXTENSIONS.contains(&ext.as_str()) && !high_value {
        return FileResult::new(path, "type");
    }
    if md.len() > cfg.max_bytes {
        return FileResult::new(path, "size");
    }

    let mut data = match read_limited(path, cfg.max_bytes + 1) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return FileResult::new(path, "perm")
        }
        Err(_) => return FileResult::new(path, "error"),
    };

    let head_len = data.len().min(BINARY_SNIFF_BYTES);
    let is_utf16_bom = data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]);
    if data[..head_len].contains(&0) && !is_utf16_bom {
        if !VIM_SWAP_EXTENSIONS.iter().any(|e| path.ends_with(e)) {
            return FileResult::new(path, "binary");
        }
        // vim swap: recover the text fragments
        for b in data.iter_mut() {
            if *b == 0 {
                *b = b'\n';
            }
        }
    }

    let text = decode(&data);
    let lines = splitlines(&text);
    let findings = apply_rules(&lines, path, cfg.entropy_min);
    FileResult {
        path: path.to_string(),
        status: "scanned",
        findings,
    }
}
