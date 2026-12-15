pub mod archive;
pub mod commit;
pub mod health;
pub mod http;
pub mod journal;
pub mod keys;
pub mod manifest;
pub mod release;
pub mod stage;
pub mod strategy;

pub use commit::commit_staged;
pub use stage::{check, stage};
pub use strategy::{cli_bin_name, daemon_bin_name, desktop_bin_name, detect_strategy};

#[cfg(test)]
mod fault_tests;
