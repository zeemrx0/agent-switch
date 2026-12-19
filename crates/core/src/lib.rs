//! agent-switch core: config, vault, safe writes, locks, state and the `Surface` trait that the adapter
//! phases implement.

pub mod adapters;
pub mod apfs_clone;
pub mod claude_statusline;
pub mod codex_log;
pub mod codex_sessions;
pub mod codex_shim;
pub mod config;
pub mod doctor;
pub mod error;
pub mod fsutil;
pub mod keychain;
pub mod live_usage;
pub mod locks;
pub mod macos_apps;
pub mod paths;
pub mod policy;
pub mod proc;
pub mod providers;
pub mod security_cli;
pub mod shallow_home;
pub mod state;
pub mod surface;
pub mod switch;
pub mod token_refresh;
pub mod usage;
pub mod vault;
pub mod verify;
pub mod watcher;

pub use error::{Error, Result};

/// Version displayed by the application and CLI.
pub const VERSION: &str = match option_env!("AGENT_SWITCH_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
