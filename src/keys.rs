//! Base64 decoding and private-key description (never prints the key body).

use crate::rules::MAX_KEY_LINES;

const OID_ALGOS: &[(&[u8], &str)] = &[
    (
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        "RSA",
    ), // 2a864886f70d010101
    (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01], "EC"), // 2a8648ce3d0201
    (&[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01], "DSA"), // 2a8648ce380401
    (&[0x2b, 0x65, 0x70], "Ed25519"),                    // 2b6570
    (&[0x2b, 0x65, 0x71], "Ed448"),                      // 2b6571
];

/// Base64 decode with Python's `base64.b64decode(validate=False)` behaviour:
/// discard characters outside the alphabet, tolerate missing padding.
pub fn b64decode(data: &str) -> Option<Vec<u8>> {
    let mut cleaned: Vec<u8> = Vec::with_capacity(data.len() + 3);
    for b in data.bytes() {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            cleaned.push(b);
        }
    }
    while !cleaned.len().is_multiple_of(4) {
        cleaned.push(b'=');
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    let mut i = 0;
    while i < cleaned.len() {
        let group = &cleaned[i..i + 4];
        let last = i + 4 == cleaned.len();
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (k, &c) in group.iter().enumerate() {
            if c == b'=' {
                if !last || k < 2 {
                    return None;
                }
                pad += 1;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[k] = match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
        i += 4;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// DER / OpenSSH parsing
// ---------------------------------------------------------------------------

/// Return (tag, value_start, value_end) of the DER element at `off`.
fn der_tlv(data: &[u8], off: usize) -> Option<(u8, usize, usize)> {
    let tag = *data.get(off)?;
    let mut length = *data.get(off + 1)? as usize;
    let mut off = off + 2;
    if length & 0x80 != 0 {
        let n = length & 0x7f;
        if n == 0 || n > 8 {
            return None;
        }
        let bytes = data.get(off..off + n)?;
        length = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
        off += n;
    }
    let end = off.checked_add(length)?;
    if end > data.len() {
        return None;
    }
    Some((tag, off, end))
}

fn der_children(data: &[u8], start: usize, end: usize) -> Option<Vec<(u8, usize, usize)>> {
    let mut out = Vec::new();
    let mut off = start;
    while off < end {
        let (tag, vs, ve) = der_tlv(data, off)?;
        out.push((tag, vs, ve));
        off = ve;
    }
    Some(out)
}

fn int_bits(data: &[u8]) -> usize {
    let mut i = 0;
    while i < data.len() && data[i] == 0 {
        i += 1;
    }
    if i == data.len() {
        return 0;
    }
    (data.len() - i - 1) * 8 + (8 - data[i].leading_zeros() as usize)
}

fn parse_der_key(kind: &str, der: &[u8]) -> Option<(Option<String>, Option<usize>)> {
    let (_, s, e) = der_tlv(der, 0)?;
    let kids = der_children(der, s, e)?;
    if kind == "RSA" || kind == "DSA" {
        // PKCS#1 RSA / OpenSSL DSA: SEQ { INT ver, INT n|p, ... }
        let (_, vs, ve) = *kids.get(1)?;
        return Some((Some(kind.to_string()), Some(int_bits(&der[vs..ve]))));
    }
    if kind == "EC" {
        // SEC1: SEQ { INT 1, OCTET priv, ... }
        let (_, vs, ve) = *kids.get(1)?;
        return Some((Some("EC".to_string()), Some((ve - vs) * 8)));
    }
    if kind.is_empty() {
        // PKCS#8: SEQ { INT 0, SEQ { OID alg, ... }, OCTET inner }
        let (_, as_, ae) = *kids.get(1)?;
        let alg_children = der_children(der, as_, ae)?;
        let (_, os_, oe) = *alg_children.first()?;
        let oid = &der[os_..oe];
        let algo = OID_ALGOS.iter().find(|(k, _)| *k == oid).map(|(_, v)| *v);
        let (_, is_, ie) = *kids.get(2)?;
        let inner = &der[is_..ie];
        return match algo {
            Some(a @ ("RSA" | "EC")) => parse_der_key(a, inner),
            Some("Ed25519") => Some((Some("Ed25519".to_string()), Some(256))),
            Some("Ed448") => Some((Some("Ed448".to_string()), Some(448))),
            other => Some((other.map(|s| s.to_string()), None)),
        };
    }
    Some((None, None))
}

fn ssh_string(data: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let len_bytes = data.get(off..off + 4)?;
    let n = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let start = off + 4;
    let end = start.checked_add(n)?;
    if end > data.len() {
        return None;
    }
    Some((&data[start..end], end))
}

fn parse_openssh_key(blob: &[u8]) -> Option<(Option<String>, Option<usize>, bool)> {
    let magic = b"openssh-key-v1\x00";
    if !blob.starts_with(magic) {
        return Some((None, None, false));
    }
    let mut off = magic.len();
    let (cipher, o) = ssh_string(blob, off)?;
    off = o;
    let (_kdf, o) = ssh_string(blob, off)?;
    off = o;
    let (_kdfopts, o) = ssh_string(blob, off)?;
    off = o;
    off += 4; // number of keys
    let (pubk, _o) = ssh_string(blob, off)?;
    let (ktype, poff) = ssh_string(pubk, 0)?;
    let encrypted = cipher != b"none";
    if ktype == b"ssh-rsa" {
        let (_e, p) = ssh_string(pubk, poff)?;
        let (n, _) = ssh_string(pubk, p)?;
        return Some((Some("RSA".to_string()), Some(int_bits(n)), encrypted));
    }
    if ktype == b"ssh-dss" {
        let (p, _) = ssh_string(pubk, poff)?;
        return Some((Some("DSA".to_string()), Some(int_bits(p)), encrypted));
    }
    if ktype == b"ssh-ed25519" {
        return Some((Some("Ed25519".to_string()), Some(256), encrypted));
    }
    if let Some(rest) = ktype.strip_prefix(b"ecdsa-sha2-nistp".as_slice()) {
        let bits = std::str::from_utf8(rest).ok().and_then(|s| s.parse().ok());
        return Some((Some("ECDSA".to_string()), bits, encrypted));
    }
    Some((
        Some(String::from_utf8_lossy(ktype).into_owned()),
        None,
        encrypted,
    ))
}

// ---------------------------------------------------------------------------
// Descriptions
// ---------------------------------------------------------------------------

/// Describe a PEM private key starting at `lines[idx]`.
///
/// Returns (label, index of the END line or idx if not found, encrypted).
pub fn describe_private_key(
    header: &str,
    lines: &[String],
    idx: usize,
    match_end: usize,
) -> (String, usize, bool) {
    let kind = header
        .replace("PRIVATE KEY BLOCK", "")
        .replace("PRIVATE KEY", "");
    let kind = kind.trim().to_string();
    let rest = &lines[idx][match_end..];
    let mut end = idx;
    let mut body: Vec<String> = Vec::new();
    if rest.contains("\\n") {
        // key embedded in a JSON/YAML string with escaped newlines
        for part in rest.split("\\n").skip(1) {
            if part.contains("-----END") {
                break;
            }
            body.push(part.to_string());
        }
    } else {
        let stop = (idx + MAX_KEY_LINES).min(lines.len());
        for (j, line) in lines.iter().enumerate().take(stop).skip(idx + 1) {
            if line.contains("-----END") {
                end = j;
                break;
            }
            body.push(line.clone());
        }
    }
    let mut encrypted = kind == "ENCRYPTED";
    let mut b64: Vec<String> = Vec::new();
    for raw in &body {
        let s = raw
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == ',');
        if s.contains(':') {
            // PEM headers: Proc-Type, DEK-Info, Version, Comment
            encrypted = encrypted || s.to_uppercase().contains("ENCRYPTED");
            continue;
        }
        b64.push(s.to_string());
    }

    let mut algo: Option<String> = None;
    let mut bits: Option<usize> = None;
    if kind == "PGP" || kind == "ENCRYPTED" {
        algo = Some(kind.clone());
    } else {
        let mut data = b64.concat();
        let pad = (4 - data.len() % 4) % 4;
        data.push_str(&"=".repeat(pad));
        if let Some(blob) = b64decode(&data) {
            if kind == "OPENSSH" {
                if let Some((a, b, enc)) = parse_openssh_key(&blob) {
                    encrypted = encrypted || enc;
                    algo = Some(match a {
                        Some(a) => format!("OPENSSH {}", a),
                        None => "OPENSSH".to_string(),
                    });
                    bits = b;
                }
            } else if let Some((a, b)) = parse_der_key(&kind, &blob) {
                algo = a;
                bits = b;
            }
        }
        if algo.is_none() {
            algo = Some(if kind.is_empty() {
                "unknown".to_string()
            } else {
                kind.clone()
            });
        }
    }

    let mut parts: Vec<String> = vec![algo.unwrap_or_else(|| "unknown".to_string())];
    if kind != "PGP" && kind != "ENCRYPTED" {
        parts.push(match bits {
            Some(b) => format!("{}-bit", b),
            None => "?-bit".to_string(),
        });
    }
    if encrypted {
        parts.push("encrypted".to_string());
    }
    let label = if kind == "PGP" {
        "PGP PRIVATE KEY BLOCK"
    } else {
        "PRIVATE KEY"
    };
    (format!("{} ({})", label, parts.join(", ")), end, encrypted)
}

pub fn describe_putty_key(algo: &str, lines: &[String], idx: usize) -> (String, bool) {
    let mut encrypted = false;
    let stop = (idx + 4).min(lines.len());
    for line in &lines[(idx + 1)..stop] {
        let low = line.to_lowercase();
        if let Some(rest) = low.strip_prefix("encryption:") {
            encrypted = rest.trim() != "none";
        }
    }
    let mut parts = vec![algo.to_string()];
    if encrypted {
        parts.push("encrypted".to_string());
    }
    (format!("PUTTY KEY ({})", parts.join(", ")), encrypted)
}
