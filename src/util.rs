//! Pure helpers: entropy, masking, placeholders, sanitizing, glob matching.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use fancy_regex::Regex;

pub const MAX_STARS: usize = 32;

/// Shannon entropy in bits per character.
pub fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut n = 0usize;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        n += 1;
    }
    let n = n as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Keep the first 4 and last 2 chars; values of 8 chars or fewer show only their length.
pub fn mask(value: &str) -> String {
    let n = value.chars().count();
    if n <= 8 {
        return format!("[{} chars]", n);
    }
    let stars = (n - 6).min(MAX_STARS);
    let head: String = value.chars().take(4).collect();
    let tail: String = value.chars().skip(n - 2).collect();
    format!("{}{}{}", head, "*".repeat(stars), tail)
}

pub fn strip_quotes(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() >= 2
        && chars[0] == chars[chars.len() - 1]
        && matches!(chars[0], '\'' | '"' | '`')
    {
        return chars[1..chars.len() - 1].iter().collect();
    }
    value.to_string()
}

// ---------------------------------------------------------------------------
// Placeholder detection (never treat templates/variables as secrets)
// ---------------------------------------------------------------------------

static LIGHT_PLACEHOLDER_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"^\$[({A-Za-z_]",             // $VAR, ${VAR}, $(cmd)
        r"^%[A-Za-z_][A-Za-z0-9_]*%$", // %VAR%
        r"^\{\{.*\}\}$",               // {{ template }}
        r"^<[^>]*>$",                  // <your-key>
        r"^\[[^\]]*\]$",               // [REDACTED]
        r"([xX*#0.])\1{5,}",           // xxxxxx, ******, 000000
        r"%[sdr]|%\(\w+\)[sdr]|\{\}",  // format strings
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

static PLACEHOLDER_WORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "changeme",
        "change_me",
        "changeit",
        "password",
        "passwd",
        "pass",
        "secret",
        "token",
        "apikey",
        "api_key",
        "example",
        "sample",
        "dummy",
        "placeholder",
        "redacted",
        "removed",
        "hidden",
        "null",
        "none",
        "nil",
        "true",
        "false",
        "undefined",
        "empty",
        "default",
        "test",
        "testing",
        "todo",
        "fixme",
        "notset",
        "not_set",
        "required",
        "optional",
        "string",
        "value",
        "foobar",
        "foo",
        "bar",
    ]
    .into_iter()
    .collect()
});

static PLACEHOLDER_SUBSTRINGS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    vec![
        "your_",
        "your-",
        "yourpass",
        "your pass",
        "your secret",
        "your token",
        "your key",
        "example",
        "changeme",
        "change_me",
        "change-me",
        "change_this",
        "placeholder",
        "redacted",
        "put your unique phrase",
        "dummy",
        "insert_",
        "insert-",
        "replace_me",
        "replaceme",
        "replace-me",
        "xxxx",
        "****",
        "....",
        "<",
        ">",
        "{{",
        "}}",
        "os.environ",
        "getenv",
        "process.env",
        "env(",
        "env[",
        "secrets.",
    ]
});

static PATH_LIKE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:/|~/|\./|\.\./)[\w./@-]*$").unwrap());
static URL_LIKE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://").unwrap());
static REGEX_LIKE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\^|\\[dws]|\[[a-zA-Z0-9]-[a-zA-Z0-9]|\{\d+,\d*\}").unwrap());
static CALL_LIKE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][\w.]*\(").unwrap());
static DOTTED_IDENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]+(?:\.[A-Za-z_]+)+$").unwrap());
static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]+$").unwrap());

/// True if `value` looks like a template/placeholder rather than a real secret.
///
/// The light check (all rules) catches variable references and filler characters.
/// The strict check (generic/keyword rules) also uses word lists and shape heuristics.
pub fn is_placeholder(value: &str, strict: bool) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return true;
    }
    if LIGHT_PLACEHOLDER_RES
        .iter()
        .any(|rx| rx.is_match(v).unwrap_or(false))
    {
        return true;
    }
    let distinct: HashSet<char> = v.chars().collect();
    if v.chars().count() >= 6 && distinct.len() <= 3 {
        return true;
    }
    if !strict {
        return false;
    }
    let low = v.to_lowercase();
    let alnum: String = low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if PLACEHOLDER_WORDS.contains(low.as_str()) || PLACEHOLDER_WORDS.contains(alnum.as_str()) {
        return true;
    }
    if PLACEHOLDER_SUBSTRINGS.iter().any(|s| low.contains(s)) {
        return true;
    }
    let all_digits = !v.is_empty() && v.chars().all(|c| c.is_numeric());
    if all_digits
        || PATH_LIKE.is_match(v).unwrap_or(false)
        || URL_LIKE.is_match(v).unwrap_or(false)
        || low.starts_with("arn:")
    {
        return true;
    }
    if REGEX_LIKE.is_match(v).unwrap_or(false) || v.split_whitespace().count() > 4 {
        // regex patterns, prose
        return true;
    }
    // PEM header, YAML tags (!vault, !Ref)
    if v.starts_with("-----") {
        return true;
    }
    let mut it = v.chars();
    matches!((it.next(), it.next()), (Some('!'), Some(c)) if c.is_ascii_alphabetic())
}

/// `"input_token": "NextToken"`, `spwd = getspnam(name)`: names, not secrets.
pub fn looks_like_identifier(value: &str, _matched: &str) -> bool {
    if CALL_LIKE.is_match(value).unwrap_or(false) || DOTTED_IDENT.is_match(value).unwrap_or(false) {
        return true;
    }
    if IDENT.is_match(value).unwrap_or(false) {
        // a lone word that repeats the key word: NextToken, passwordField
        let low = value.to_lowercase();
        return ["pass", "pwd", "secret", "token", "key", "cred"]
            .iter()
            .any(|k| low.contains(k));
    }
    false
}

/// Make text safe to print: no terminal escapes, no control chars.
pub fn sanitize(text: &str) -> String {
    text.replace('\t', " ")
        .chars()
        .map(|c| {
            let u = c as u32;
            if u <= 0x08 || (0x0b..=0x1f).contains(&u) || (0x7f..=0x9f).contains(&u) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Split on the same boundaries as Python's `str.splitlines()`.
pub fn splitlines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if boundary {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Python `os.path.splitext` on the final path component: returns (stem, ext-with-dot).
pub fn splitext(path: &str) -> (&str, &str) {
    let base_start = path.rfind('/').map(|i| i + 1).unwrap_or(0);
    let base = &path[base_start..];
    let dot = match base.rfind('.') {
        Some(d) => d,
        None => return (path, ""),
    };
    // Leading periods belong to the root: ".env" has no extension,
    // but ".env.local" has extension ".local".
    if base[..dot].chars().all(|c| c == '.') {
        return (path, "");
    }
    let split = base_start + dot;
    (&path[..split], &path[split..])
}

/// Lowercased extension (with dot), Python-style; "" when there is none.
pub fn ext_lower(path: &str) -> String {
    splitext(path).1.to_lowercase()
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn round2(x: f64) -> f64 {
    format!("{:.2}", x).parse::<f64>().unwrap_or(x)
}

/// Format a rounded float the way Python's `json` prints `round(x, 2)`.
pub fn fmt_float2(x: f64) -> String {
    let r = round2(x);
    if r.fract() == 0.0 {
        format!("{:.1}", r)
    } else {
        format!("{}", r)
    }
}

// ---------------------------------------------------------------------------
// fnmatch-style glob matching (case-sensitive, `*` matches any chars incl. `/`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Star,
    Any,
    Lit(char),
    Class {
        neg: bool,
        ranges: Vec<(char, char)>,
    },
}

fn parse_glob(pat: &str) -> Vec<Tok> {
    let chars: Vec<char> = pat.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(toks.last(), Some(Tok::Star)) {
                    toks.push(Tok::Star);
                }
                i += 1;
            }
            '?' => {
                toks.push(Tok::Any);
                i += 1;
            }
            '[' => {
                // find closing ']' (a ']' right after '[' or '[!' is a literal)
                let mut j = i + 1;
                if j < chars.len() && chars[j] == '!' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    j += 1;
                }
                if j >= chars.len() {
                    toks.push(Tok::Lit('['));
                    i += 1;
                    continue;
                }
                let mut k = i + 1;
                let neg = if chars[k] == '!' {
                    k += 1;
                    true
                } else {
                    false
                };
                let mut ranges = Vec::new();
                let mut chars_in: Vec<char> = chars[k..j].to_vec();
                // hyphen at the start/end of the class is a literal
                let mut idx = 0;
                while idx < chars_in.len() {
                    if idx + 2 < chars_in.len() && chars_in[idx + 1] == '-' {
                        ranges.push((chars_in[idx], chars_in[idx + 2]));
                        idx += 3;
                    } else {
                        if chars_in[idx] == '-' && (idx == 0 || idx == chars_in.len() - 1) {
                            ranges.push(('-', '-'));
                        } else {
                            ranges.push((chars_in[idx], chars_in[idx]));
                        }
                        idx += 1;
                    }
                }
                chars_in.clear();
                toks.push(Tok::Class { neg, ranges });
                i = j + 1;
            }
            c => {
                toks.push(Tok::Lit(c));
                i += 1;
            }
        }
    }
    toks
}

fn tok_matches(tok: &Tok, c: char) -> bool {
    match tok {
        Tok::Any => true,
        Tok::Lit(l) => *l == c,
        Tok::Class { neg, ranges } => {
            let inside = ranges.iter().any(|&(a, b)| c >= a && c <= b);
            inside != *neg
        }
        Tok::Star => false,
    }
}

/// Python `fnmatch.fnmatch` equivalent: whole-string glob match.
pub fn fnmatch(name: &str, pat: &str) -> bool {
    let toks = parse_glob(pat);
    let text: Vec<char> = name.chars().collect();
    let mut pi = 0usize;
    let mut ni = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ni = 0usize;
    while ni < text.len() {
        if pi < toks.len() && tok_matches(&toks[pi], text[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < toks.len() && toks[pi] == Tok::Star {
            star_pi = Some(pi);
            star_ni = ni;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ni += 1;
            ni = star_ni;
        } else {
            return false;
        }
    }
    while pi < toks.len() && toks[pi] == Tok::Star {
        pi += 1;
    }
    pi == toks.len()
}
