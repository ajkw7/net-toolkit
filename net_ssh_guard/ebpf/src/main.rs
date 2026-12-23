#![no_std]
#![no_main]
// `core` has no atomic types for the BPF targets, see `atomic_increment`.
#![feature(asm_experimental_arch)]

use core::arch::asm;

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, LruHashMap},
    programs::XdpContext,
};
use net_ssh_guard_ebpf_common::{
    AttemptInfo, GuardConfig, IpKey, MapOps, PacketReader, filter_packet,
};

/// Per-source connection-attempt counters.
#[map]
static IP_MAP: LruHashMap<IpKey, AttemptInfo> = LruHashMap::with_max_entries(65536, 0);

/// Explicitly banned sources; checked first so already-banned traffic is
/// dropped with the least work. Value is the ban's prefix length (128 for a
/// single IPv4 or IPv6 address).
#[map]
static BANNED_MAP: LruHashMap<IpKey, u8> = LruHashMap::with_max_entries(65536, 0);

/// Runtime configuration; single entry at key 0.
#[map]
static CONFIG_MAP: Array<GuardConfig> = Array::with_max_entries(1, 0);

struct XdpPacket<'a>(&'a XdpContext);

impl XdpPacket<'_> {
    #[inline(always)]
    fn ptr_at<T>(&self, offset: usize) -> Option<*const T> {
        let start = self.0.data();
        let end = self.0.data_end();
        let len = core::mem::size_of::<T>();
        let addr = start.checked_add(offset)?;
        if addr.checked_add(len)? > end {
            return None;
        }
        Some(addr as *const T)
    }
}

impl PacketReader for XdpPacket<'_> {
    #[inline(always)]
    fn read_u8(&self, offset: usize) -> Option<u8> {
        let ptr = self.ptr_at::<u8>(offset)?;
        // SAFETY: `ptr_at` verified `start + offset + 1 <= data_end`.
        Some(unsafe { core::ptr::read_unaligned(ptr) })
    }

    #[inline(always)]
    fn read_be16(&self, offset: usize) -> Option<u16> {
        let ptr = self.ptr_at::<[u8; 2]>(offset)?;
        // SAFETY: `ptr_at` verified `start + offset + 2 <= data_end`.
        let bytes = unsafe { core::ptr::read_unaligned(ptr) };
        Some(u16::from_be_bytes(bytes))
    }

    #[inline(always)]
    fn read_bytes<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let ptr = self.ptr_at::<[u8; N]>(offset)?;
        // SAFETY: `ptr_at` verified `start + offset + N <= data_end`.
        Some(unsafe { core::ptr::read_unaligned(ptr) })
    }
}

/// Adds 1 to a counter that other CPUs may be updating at the same time,
/// like C's `__sync_fetch_and_add` with its result unused.
///
/// # Safety
///
/// `counter` must point to an aligned `u64` in map memory.
#[inline(always)]
unsafe fn atomic_increment(counter: *mut u64) {
    // SAFETY: the caller guarantees a valid pointer; `lock +=` is the atomic
    // add that every eBPF kernel supports, and it changes no register.
    unsafe {
        asm!(
            "lock *(u64 *)({counter} + 0) += {one}",
            counter = in(reg) counter,
            one = in(reg) 1u64,
            options(nostack),
        );
    }
}

struct KernelMaps;

impl MapOps for KernelMaps {
    #[inline(always)]
    fn config(&self) -> Option<GuardConfig> {
        CONFIG_MAP.get(0).copied()
    }

    #[inline(always)]
    fn is_banned(&self, key: &IpKey, prefix: u8) -> bool {
        // SAFETY: `BANNED_MAP` is a preallocated LRU hash map storing `u8` values.
        unsafe { BANNED_MAP.get(key) }.is_some_and(|&banned_prefix| banned_prefix == prefix)
    }

    #[inline(always)]
    fn now_ns(&self) -> u64 {
        // SAFETY: `bpf_ktime_get_ns` takes no pointers and is valid in XDP context.
        unsafe { bpf_ktime_get_ns() }
    }

    #[inline(always)]
    fn record_syn(&mut self, key: &IpKey, now_ns: u64, window_ns: u64) {
        if let Some(existing) = IP_MAP.get_ptr_mut(key) {
            // SAFETY: pointer returned by `IP_MAP.get_ptr_mut` points to a valid
            // `AttemptInfo` value in kernel map memory.
            let last_seen_ns = unsafe { (*existing).last_seen_ns };
            if now_ns >= last_seen_ns && now_ns.saturating_sub(last_seen_ns) <= window_ns {
                // SAFETY: as above; `count` is an aligned `u64` in that value.
                unsafe { atomic_increment(&raw mut (*existing).count) };
                return;
            }
        }

        let updated = AttemptInfo {
            count: 1,
            last_seen_ns: now_ns,
        };
        let _ = IP_MAP.insert(key, &updated, 0);
    }
}

#[xdp]
pub fn xdp_ssh_filter(ctx: XdpContext) -> u32 {
    filter_packet(&XdpPacket(&ctx), &mut KernelMaps)
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
