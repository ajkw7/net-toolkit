//! Runtime configuration helpers.

pub use crate::node::TransferConfig;

/// Where the node saves incoming files by default, for display only.
pub fn default_receive_dir_hint() -> String {
    std::env::var("NETFT_RECEIVE_DIR").unwrap_or_else(|_| "~/.netft/received".to_string())
}
