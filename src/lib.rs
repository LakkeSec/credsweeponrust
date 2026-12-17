//! credsweep — local credential hunter for Linux.
//!
//! Searches a filesystem for passwords, API keys, tokens and private keys left in
//! config files, shell history, .env files and backups, and masks every secret in
//! its output so results can be screenshotted or pasted into a report safely.
//!
//! Only run credsweep on systems you own or are explicitly authorized to test.

pub mod banner;
pub mod keys;
pub mod output;
pub mod progress;
pub mod rules;
pub mod run;
pub mod scan;
pub mod util;
pub mod walk;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ETHICS: &str =
    "Only run credsweep on systems you own or are explicitly authorized to test.";
