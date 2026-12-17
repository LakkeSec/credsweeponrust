//! Multi-threaded scanning driver.

use rayon::prelude::*;

use crate::progress::{Progress, ProgressStyle};
use crate::scan::{scan_file, Config, FileResult, Finding};
use crate::walk::{iter_files, Stats};

pub fn scan_paths(
    roots: &[String],
    cfg: &Config,
    threads: usize,
    progress_style: ProgressStyle,
) -> (Vec<Finding>, Stats) {
    let stats = Stats::default();
    let threads = threads.max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("failed to build thread pool");
    let paths: Vec<String> = iter_files(roots, cfg, &stats).collect();
    let results: Vec<FileResult> = {
        let progress = Progress::new(paths.len(), progress_style);
        pool.install(|| {
            paths
                .par_iter()
                .map(|path| {
                    let res = scan_file(path, cfg);
                    progress.advance();
                    res
                })
                .collect()
        })
    };
    let mut findings = Vec::new();
    for res in results {
        stats.add(res.status);
        findings.extend(res.findings);
    }
    (findings, stats)
}
