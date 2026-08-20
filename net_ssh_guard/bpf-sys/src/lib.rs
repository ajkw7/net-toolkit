//! Generated libbpf-rs skeleton for `ssh_monitor.bpf.c`. See this crate's
//! `Cargo.toml` for why the codegen lives in its own crate. Consumed only
//! by `net_ssh_guard`'s `src/bpf.rs`.
#![cfg(target_os = "linux")]
#![allow(missing_docs)]

include!(concat!(env!("OUT_DIR"), "/ssh_monitor.skel.rs"));
