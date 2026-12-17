//! Terminal progress bar for long scans.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MIN_BAR_WIDTH: usize = 8;
const MAX_BAR_WIDTH: usize = 40;
const REDRAW_INTERVAL_MS: u64 = 80;

/// Progress bar configuration. The bar is only drawn when `enabled` is true.
#[derive(Debug, Clone, Copy)]
pub struct ProgressStyle {
    pub enabled: bool,
    pub width: usize,
    pub color: bool,
}

impl ProgressStyle {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            width: 80,
            color: false,
        }
    }
}

pub struct Progress {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    total: usize,
    done: AtomicUsize,
    width: usize,
    color: bool,
    start: Instant,
    last_draw_ms: AtomicU64,
    draw_lock: Mutex<()>,
}

impl Inner {
    fn render(&self, done: usize) {
        let line = format_progress(done, self.total, self.width, self.color);
        write_progress(&line);
    }
}

impl Progress {
    /// Start a progress bar over `total` files. Renders an initial 0% frame when enabled.
    pub fn new(total: usize, style: ProgressStyle) -> Self {
        let inner = if style.enabled && total > 0 {
            let inner = Arc::new(Inner {
                total,
                done: AtomicUsize::new(0),
                width: style.width,
                color: style.color,
                start: Instant::now(),
                last_draw_ms: AtomicU64::new(0),
                draw_lock: Mutex::new(()),
            });
            inner.render(0);
            Some(inner)
        } else {
            None
        };
        Self { inner }
    }

    /// Record one finished file, redrawing at most every 80 ms.
    pub fn advance(&self) {
        let Some(inner) = &self.inner else {
            return;
        };
        let done = inner.done.fetch_add(1, Ordering::Relaxed) + 1;
        if done >= inner.total {
            return; // finish() draws the 100% frame
        }
        let elapsed = inner.start.elapsed().as_millis() as u64;
        if elapsed.saturating_sub(inner.last_draw_ms.load(Ordering::Relaxed)) < REDRAW_INTERVAL_MS {
            return;
        }
        let Ok(_guard) = inner.draw_lock.try_lock() else {
            return;
        };
        let elapsed = inner.start.elapsed().as_millis() as u64;
        if elapsed.saturating_sub(inner.last_draw_ms.load(Ordering::Relaxed)) < REDRAW_INTERVAL_MS {
            return;
        }
        inner.last_draw_ms.store(elapsed, Ordering::Relaxed);
        inner.render(done.min(inner.total));
    }

    /// Draw the final 100% frame and erase the progress line.
    pub fn finish(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.done.store(inner.total, Ordering::Relaxed);
            let _guard = inner
                .draw_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner.render(inner.total);
            clear_progress();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Pure formatter for the progress line, kept separate so it is easy to test.
pub fn format_progress(done: usize, total: usize, width: usize, color: bool) -> String {
    let total = total.max(1);
    let done = done.min(total);
    let pct = (done as u64 * 100 / total as u64) as usize;
    let suffix = format!(" {}/{} files ({}%)", done, total, pct);
    let prefix = "Scanning [";
    let available = width.saturating_sub(prefix.len() + suffix.len() + 1);
    let bar_width = available.clamp(MIN_BAR_WIDTH, MAX_BAR_WIDTH);
    let filled = done * bar_width / total;
    let empty = bar_width - filled;
    let mut bar = String::with_capacity(bar_width + 16);
    if color {
        bar.push_str("\x1b[36m");
        bar.push_str(&"#".repeat(filled));
        bar.push_str("\x1b[0m");
        bar.push_str(&"-".repeat(empty));
    } else {
        bar.push_str(&"#".repeat(filled));
        bar.push_str(&"-".repeat(empty));
    }
    format!("{}{}]{}", prefix, bar, suffix)
}

fn write_progress(line: &str) {
    let mut err = io::stderr().lock();
    let _ = write!(err, "\r\x1b[2K{}", line);
    let _ = err.flush();
}

fn clear_progress() {
    let mut err = io::stderr().lock();
    let _ = write!(err, "\r\x1b[2K");
    let _ = err.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_progress_basic() {
        let line = format_progress(0, 100, 80, false);
        assert!(line.starts_with("Scanning ["));
        assert!(line.ends_with(" 0/100 files (0%)"));
        assert!(!line.contains('#'));
        assert!(!line.contains('\x1b'));

        let line = format_progress(50, 100, 80, false);
        assert!(line.contains("50/100 files (50%)"));
        assert!(line.contains('#'));

        let line = format_progress(100, 100, 80, true);
        assert!(line.contains("100/100 files (100%)"));
        assert!(line.contains("\x1b[36m"));
        assert!(line.ends_with("\x1b[0m] 100/100 files (100%)"));
        assert!(!line.contains('-'));
    }

    #[test]
    fn test_format_progress_clamps_bar_width() {
        let narrow = format_progress(1, 10, 30, false);
        let wide = format_progress(1, 10, 200, false);
        let bar_len = |line: &str| {
            let start = line.find('[').unwrap() + 1;
            let end = line.rfind(']').unwrap();
            line[start..end].chars().count()
        };
        assert!(bar_len(&narrow) >= MIN_BAR_WIDTH);
        assert!(bar_len(&wide) <= MAX_BAR_WIDTH);
        // Out-of-range values must not panic and are clamped.
        let _ = format_progress(5, 0, 80, false);
        let _ = format_progress(999, 10, 0, true);
    }
}
