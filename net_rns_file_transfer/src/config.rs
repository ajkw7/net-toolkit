/// Where the bridge subprocess (rns_bridge/config.py) saves incoming
/// files, for display only. Mirrors that module's own env-var override
/// so this can't silently drift from the real value.
pub fn default_receive_dir_hint() -> String {
    std::env::var("NETFT_RECEIVE_DIR").unwrap_or_else(|_| "~/.netft/received".to_string())
}
