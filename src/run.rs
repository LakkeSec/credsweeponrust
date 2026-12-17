//! Multi-threaded scanning driver.

use rayon::prelude::*;

use crate::scan::{scan_file, Config, FileResult, Finding};
use crate::walk::{iter_files, Stats};

pub fn scan_paths(roots: &[String], cfg: &Config, threads: usize) -> (Vec<Finding>, Stats) {
    let stats = Stats::default();
    let threads = threads.max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("failed to build thread pool");
    let results: Vec<FileResult> = pool.install(|| {
        iter_files(roots, cfg, &stats)
            .par_bridge()
            .map(|path| scan_file(&path, cfg))
            .collect()
    });
    let mut findings = Vec::new();
    for res in results {
        stats.add(res.status);
        findings.extend(res.findings);
    }
    (findings, stats)
}
