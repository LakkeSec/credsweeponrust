//! Filesystem walking (iterative, loop-safe, symlink-aware).

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::rules::{is_high_value, HIGH_VALUE_DIRS, SKIP_ABS_DIRS, SKIP_DIR_NAMES};
use crate::scan::Config;
use crate::util::{basename, fnmatch};

#[derive(Default)]
pub struct Stats {
    pub scanned: AtomicUsize,
    pub binary: AtomicUsize,
    pub size: AtomicUsize,
    pub type_: AtomicUsize,
    pub special: AtomicUsize,
    pub perm: AtomicUsize,
    pub error: AtomicUsize,
}

impl Stats {
    pub fn add(&self, status: &str) {
        let counter = match status {
            "scanned" => &self.scanned,
            "binary" => &self.binary,
            "size" => &self.size,
            "type" => &self.type_,
            "special" => &self.special,
            "perm" => &self.perm,
            _ => &self.error,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_perm(&self) {
        self.perm.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_error(&self) {
        self.error.fetch_add(1, Ordering::Relaxed);
    }
}

/// Match against the full path and the basename; `*` matches any chars incl. `/`.
pub fn excluded(path: &str, cfg: &Config) -> bool {
    let base = basename(path);
    cfg.excludes
        .iter()
        .any(|g| fnmatch(path, g) || fnmatch(base, g))
}

fn parent_basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => basename(&path[..i]),
        None => "",
    }
}

fn skip_dir(path: &str, name: &str, cfg: &Config) -> bool {
    if SKIP_DIR_NAMES.contains(&name) {
        return true;
    }
    if SKIP_ABS_DIRS.contains(&path)
        || SKIP_ABS_DIRS
            .iter()
            .any(|d| path.starts_with(&format!("{}/", d)))
    {
        return true;
    }
    if name == "objects" && parent_basename(path) == ".git" {
        return true;
    }
    if !cfg.include_hidden && name.starts_with('.') && !HIGH_VALUE_DIRS.contains(&name) {
        return true;
    }
    excluded(path, cfg)
}

pub struct FileIter<'a> {
    cfg: &'a Config,
    stats: &'a Stats,
    stack: Vec<String>,
    seen: HashSet<(u64, u64)>,
    pending: VecDeque<String>,
    initial: std::vec::IntoIter<String>,
}

impl<'a> FileIter<'a> {
    pub fn new(roots: &[String], cfg: &'a Config, stats: &'a Stats) -> Self {
        let mut initial: Vec<String> = Vec::new();
        let mut stack: Vec<String> = Vec::new();
        for root in roots {
            let is_file = fs::metadata(root).map(|m| m.is_file()).unwrap_or(false);
            if is_file {
                initial.push(root.clone());
                continue;
            }
            let is_dir = fs::metadata(root).map(|m| m.is_dir()).unwrap_or(false);
            if is_dir {
                stack.push(root.clone());
            }
        }
        stack.reverse();
        FileIter {
            cfg,
            stats,
            stack,
            seen: HashSet::new(),
            pending: VecDeque::new(),
            initial: initial.into_iter(),
        }
    }

    fn scan_dir(&mut self, d: &str) {
        let md = match fs::metadata(d) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                self.stats.inc_perm();
                return;
            }
            Err(_) => {
                self.stats.inc_error();
                return;
            }
        };
        if !self.seen.insert((md.dev(), md.ino())) {
            return;
        }
        let rd = match fs::read_dir(d) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                self.stats.inc_perm();
                return;
            }
            Err(_) => {
                self.stats.inc_error();
                return;
            }
        };
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for ent in rd {
            match ent {
                Ok(e) => entries.push(e),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.stats.inc_perm();
                    return;
                }
                Err(_) => {
                    self.stats.inc_error();
                    return;
                }
            }
        }
        entries.sort_by_key(|e| e.file_name());

        let mut subdirs: Vec<String> = Vec::new();
        for entry in entries {
            let path = entry.path();
            let path_s = path.to_string_lossy().into_owned();
            let name = entry.file_name().to_string_lossy().into_owned();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    self.stats.inc_error();
                    continue;
                }
            };
            if ft.is_symlink() && !self.cfg.follow_symlinks {
                continue;
            }
            let (is_dir, is_file);
            if ft.is_symlink() {
                // follow_symlinks is true here
                match fs::metadata(&path) {
                    Ok(m) => {
                        is_dir = m.is_dir();
                        is_file = m.is_file();
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        // broken symlink: neither a dir nor a file
                        is_dir = false;
                        is_file = false;
                    }
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        self.stats.inc_perm();
                        continue;
                    }
                    Err(_) => {
                        self.stats.inc_error();
                        continue;
                    }
                }
            } else {
                is_dir = ft.is_dir();
                is_file = ft.is_file();
            }

            if is_dir {
                if !skip_dir(&path_s, &name, self.cfg) {
                    subdirs.push(path_s);
                }
            } else if is_file {
                if excluded(&path_s, self.cfg) {
                    continue;
                }
                if !self.cfg.include_hidden && name.starts_with('.') && !is_high_value(&path_s) {
                    continue;
                }
                self.pending.push_back(path_s);
            }
        }
        // Depth-first: the last subdir is visited next, like a stack push.
        self.stack.extend(subdirs.into_iter().rev());
    }
}

impl Iterator for FileIter<'_> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        if let Some(p) = self.initial.next() {
            return Some(p);
        }
        loop {
            if let Some(p) = self.pending.pop_front() {
                return Some(p);
            }
            let d = self.stack.pop()?;
            self.scan_dir(&d);
        }
    }
}

/// Yield candidate file paths under `roots` (iterative, loop-safe).
pub fn iter_files<'a>(roots: &[String], cfg: &'a Config, stats: &'a Stats) -> FileIter<'a> {
    FileIter::new(roots, cfg, stats)
}
