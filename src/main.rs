//! credsweep CLI.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, ValueEnum};

use credsweep::banner::render_banner;
use credsweep::output::{
    finding_view, format_json, format_markdown, format_summary, format_table, sort_findings,
};
use credsweep::progress::ProgressStyle;
use credsweep::rules::{Severity, DEFAULT_ENTROPY, DEFAULT_MAX_SIZE_MB, DEFAULT_PATHS};
use credsweep::run::scan_paths;
use credsweep::scan::Config;
use credsweep::util::sanitize;
use credsweep::{ETHICS, VERSION};

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Md,
}

#[derive(Clone, Copy, ValueEnum)]
enum MinSeverity {
    Low,
    Med,
    High,
}

impl From<MinSeverity> for Severity {
    fn from(v: MinSeverity) -> Severity {
        match v {
            MinSeverity::Low => Severity::Low,
            MinSeverity::Med => Severity::Med,
            MinSeverity::High => Severity::High,
        }
    }
}

fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

#[derive(Parser)]
#[command(
    name = "credsweep",
    version = VERSION,
    about = "Local credential hunter. Finds secrets on disk and masks them in the output.",
    after_help = ETHICS
)]
struct Args {
    /// files/directories to scan (default: /home, /root, /etc, /opt, /var/www, /srv, /tmp)
    #[arg(value_name = "PATH")]
    paths: Vec<String>,

    #[arg(short = 'o', long = "output", value_enum, default_value_t = OutputFormat::Table)]
    output: OutputFormat,

    /// show unmasked secrets (prints a warning)
    #[arg(long)]
    raw: bool,

    #[arg(long = "min-severity", value_enum, default_value_t = MinSeverity::Low)]
    min_severity: MinSeverity,

    /// scan dotfiles and dot-directories (default)
    #[arg(long = "include-hidden", conflicts_with = "no_hidden")]
    include_hidden: bool,

    /// skip dotfiles, except known credential files (.env, .aws/, histories, ...)
    #[arg(long = "no-hidden")]
    no_hidden: bool,

    /// skip files bigger than this (MB)
    #[arg(long = "max-size", value_name = "MB", default_value_t = DEFAULT_MAX_SIZE_MB)]
    max_size: f64,

    /// extra exclude pattern, matched against path and basename (repeatable)
    #[arg(long = "exclude", value_name = "GLOB")]
    exclude: Vec<String>,

    #[arg(long, value_name = "N", default_value_t = default_threads())]
    threads: usize,

    /// entropy threshold for generic rules; below it they are 'low'
    #[arg(long, value_name = "BITS", default_value_t = DEFAULT_ENTROPY)]
    entropy: f64,

    /// follow symlinks (loop-safe)
    #[arg(long = "follow-symlinks")]
    follow_symlinks: bool,

    /// disable colors
    #[arg(long = "no-color")]
    no_color: bool,

    /// skip the ASCII-art banner (it is only shown when stderr is a terminal)
    #[arg(long = "no-banner")]
    no_banner: bool,

    /// force the progress bar on (shown on stderr; on by default when stderr is a terminal)
    #[arg(long, conflicts_with = "no_progress")]
    progress: bool,

    /// disable the progress bar
    #[arg(long = "no-progress")]
    no_progress: bool,

    /// only print findings, no banner, progress or summary
    #[arg(short = 'q', long)]
    quiet: bool,
}

fn use_color(is_tty: bool, disabled: bool) -> bool {
    if disabled {
        return false;
    }
    match std::env::var("NO_COLOR") {
        Ok(v) if !v.is_empty() => return false,
        _ => {}
    }
    is_tty
}

fn term_width(fallback: usize) -> usize {
    if let Ok(v) = std::env::var("COLUMNS") {
        if let Ok(n) = v.parse::<usize>() {
            if n > 0 {
                return n;
            }
        }
    }
    terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .unwrap_or(fallback)
}

fn main() -> ExitCode {
    let args = Args::parse();

    let err_color = use_color(std::io::stderr().is_terminal(), args.no_color);
    if args.raw {
        let msg =
            "WARNING: --raw is set, secrets will be printed UNMASKED. Do not share this output.";
        if err_color {
            eprintln!("\x1b[1;31m{}\x1b[0m", msg);
        } else {
            eprintln!("{}", msg);
        }
    }

    let mut roots: Vec<String> = Vec::new();
    if !args.paths.is_empty() {
        for p in &args.paths {
            if std::path::Path::new(p).exists() {
                roots.push(p.clone());
            } else {
                eprintln!("credsweep: no such path: {}", sanitize(p));
            }
        }
    } else {
        for p in DEFAULT_PATHS {
            if std::path::Path::new(p).exists() {
                roots.push(p.to_string());
            }
        }
    }
    if roots.is_empty() {
        eprintln!("credsweep: nothing to scan");
        return ExitCode::from(2);
    }

    if !args.quiet {
        let targets = roots
            .iter()
            .map(|r| sanitize(r))
            .collect::<Vec<_>>()
            .join(", ");
        if !args.no_banner && std::io::stderr().is_terminal() {
            let width = term_width(80);
            eprintln!("{}", render_banner(err_color, width, args.raw));
            eprintln!("scanning: {}", targets);
        } else {
            eprintln!("credsweep {} - scanning: {}", VERSION, targets);
        }
    }

    let cfg = Config {
        max_bytes: (args.max_size * 1024.0 * 1024.0) as u64,
        entropy_min: args.entropy,
        include_hidden: !args.no_hidden || args.include_hidden,
        follow_symlinks: args.follow_symlinks,
        excludes: args.exclude.clone(),
    };

    let progress_style = ProgressStyle {
        enabled: !args.quiet
            && !args.no_progress
            && (args.progress || std::io::stderr().is_terminal()),
        width: term_width(80),
        color: err_color,
    };

    let start = Instant::now();
    let (mut findings, stats) = scan_paths(&roots, &cfg, args.threads, progress_style);
    let elapsed = start.elapsed().as_secs_f64();

    let min_rank: Severity = args.min_severity.into();
    findings.retain(|f| f.severity >= min_rank);
    sort_findings(&mut findings);
    let views: Vec<_> = findings.iter().map(|f| finding_view(f, args.raw)).collect();

    let summary = format_summary(&stats, &findings, elapsed);
    match args.output {
        OutputFormat::Json => {
            println!("{}", format_json(&views));
            if !args.quiet {
                eprintln!("{}", summary);
            }
        }
        OutputFormat::Md => {
            if views.is_empty() {
                println!("_No findings._");
            } else {
                println!("{}", format_markdown(&views));
            }
            if !args.quiet {
                println!("\n```\n{}\n```", summary);
            }
        }
        OutputFormat::Table => {
            let tty = std::io::stdout().is_terminal();
            let width = if tty { term_width(200) } else { 200 };
            if !views.is_empty() {
                println!(
                    "{}",
                    format_table(&views, use_color(tty, args.no_color), width, args.raw)
                );
            } else if !args.quiet {
                println!("No findings.");
            }
            if !args.quiet {
                println!("\n{}", summary);
            }
        }
    }
    ExitCode::SUCCESS
}
