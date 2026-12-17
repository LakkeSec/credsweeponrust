//! End-to-end CLI tests on the fixture directory.
//! Every secret in the fixtures is fake.

use std::path::PathBuf;
use std::process::{Command, Output};

const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const GH_TOKEN: &str = "ghp_FAKE0123456789abcdefFAKEghijklmnopqr";

const FIXTURE_SECRETS: &[&str] = &[
    AWS_SECRET,
    GH_TOKEN,
    "FakeR00tPw!",
    "Fake-Ssh-Pass9",
    "FakeAdm1nPass",
    "FakeGitT0ken42",
    "Fk9#qL2vX7pZ",
    "FakePgPass77",
    "FakeWpDbPass!23",
    "summer2024",
    "Fk_tok_9Qw2Lp7Zx3Vb",
];

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn run_cli(args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_credsweep"))
        .arg(fixtures())
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("failed to run credsweep");
    assert!(
        out.status.success(),
        "cli failed ({:?}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn sev_rank(s: &str) -> i32 {
    match s {
        "high" => 2,
        "med" => 1,
        _ => 0,
    }
}

/// Validate the JSON output shape (fixed keys, fixed order) and return the views.
fn parse_views(stdout: &str) -> Vec<serde_json::Value> {
    let views: Vec<serde_json::Value> = serde_json::from_str(stdout).expect("valid JSON");
    let keys = [
        "severity", "rule_id", "rule", "path", "line", "value", "context", "entropy", "masked",
    ];
    let field_names: Vec<String> = stdout
        .lines()
        .filter(|l| l.starts_with("    \""))
        .map(|l| l.trim_start().split('"').nth(1).unwrap_or("").to_string())
        .collect();
    assert_eq!(field_names.len(), views.len() * keys.len());
    for (vi, v) in views.iter().enumerate() {
        let obj = v.as_object().expect("view is an object");
        assert_eq!(obj.len(), keys.len());
        for (ki, k) in keys.iter().enumerate() {
            assert!(obj.contains_key(*k), "missing key {}", k);
            assert_eq!(
                field_names[vi * keys.len() + ki],
                *k,
                "key order mismatch in view {}",
                vi
            );
        }
    }
    views
}

#[test]
fn test_no_fixture_secret_in_masked_output() {
    for fmt in ["table", "json", "md"] {
        let out = run_cli(&["-o", fmt]);
        let all = text(&out);
        for secret in FIXTURE_SECRETS.iter().chain([AWS_KEY].iter()) {
            assert!(!all.contains(secret), "{} leaked in {} output", secret, fmt);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("\x1b["),
            "no colors when not a TTY ({})",
            fmt
        );
    }
}

#[test]
fn test_raw_prints_secrets_and_warning() {
    let out = run_cli(&["--raw", "-o", "json"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stderr.contains("UNMASKED"));
    assert!(stdout.contains(GH_TOKEN));
}

#[test]
fn test_json_output_shape() {
    let out = run_cli(&["-o", "json", "-q"]);
    assert!(out.stderr.is_empty(), "quiet json writes nothing to stderr");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let views = parse_views(&stdout);
    assert!(!views.is_empty());
    let sev: Vec<i32> = views
        .iter()
        .map(|v| sev_rank(v["severity"].as_str().unwrap()))
        .collect();
    let mut sorted = sev.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(sev, sorted);
    let found: std::collections::HashSet<&str> = views
        .iter()
        .map(|v| v["rule_id"].as_str().unwrap())
        .collect();
    for required in [
        "aws-access-key",
        "aws-secret-key",
        "private-key",
        "keepass-db",
        "github-token",
    ] {
        assert!(found.contains(required), "missing rule {}", required);
    }
    // masked flags are true, line is null for whole-file findings
    for v in &views {
        assert_eq!(v["masked"], serde_json::Value::Bool(true));
    }
    let kdbx = views.iter().find(|v| v["rule_id"] == "keepass-db").unwrap();
    assert!(kdbx["line"].is_null());
    assert_eq!(kdbx["value"], "[file exists]");
}

#[test]
fn test_min_severity_filter() {
    let out = run_cli(&["-o", "json", "-q", "--min-severity", "high"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let views = parse_views(&stdout);
    assert!(!views.is_empty());
    assert!(views.iter().all(|v| v["severity"] == "high"));
}

#[test]
fn test_quiet_has_no_summary() {
    let quiet = run_cli(&["-q"]);
    assert!(!text(&quiet).contains("Scanned"));
    let normal = run_cli(&[]);
    assert!(String::from_utf8_lossy(&normal.stdout).contains("Scanned"));
}

#[test]
fn test_no_banner_when_not_a_tty() {
    let out = run_cli(&[]);
    assert!(!text(&out).contains("|_|"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("scanning:"));
}

#[test]
fn test_nonexistent_path_exits_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_credsweep"))
        .arg("/definitely/not/a/real/path/xyz")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no such path"));
}

#[test]
fn test_progress_override() {
    let out = run_cli(&["--progress", "-o", "json"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Scanning ["), "stderr: {}", stderr);
    assert!(stderr.contains("\x1b[2K"), "stderr: {}", stderr);

    let quiet = run_cli(&["-q", "--progress"]);
    assert!(
        !String::from_utf8_lossy(&quiet.stderr).contains("Scanning ["),
        "quiet mode must not draw progress"
    );
}
