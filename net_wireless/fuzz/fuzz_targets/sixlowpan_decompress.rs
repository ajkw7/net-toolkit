#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::sixlowpan::{AddressContext, AddressContexts, L2Addr, decompress};

fn take_l2(rest: &mut &[u8]) -> Option<L2Addr> {
    let (&tag, tail) = rest.split_first()?;
    *rest = tail;
    match tag % 3 {
        0 => None,
        1 => {
            if rest.len() < 2 {
                return None;
            }
            let (head, tail) = rest.split_at(2);
            *rest = tail;
            Some(L2Addr::Short([head[0], head[1]]))
        }
        _ => {
            if rest.len() < 8 {
                return None;
            }
            let (head, tail) = rest.split_at(8);
            *rest = tail;
            Some(L2Addr::Extended(head.try_into().ok()?))
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let src = take_l2(&mut rest);
    let dst = take_l2(&mut rest);
    let mut contexts = AddressContexts::new();
    if rest.len() >= 18 {
        let (cid_and_len, tail) = rest.split_at(2);
        let (prefix_bytes, packet) = tail.split_at(16);
        let cid = cid_and_len[0] & 0x0F;
        let len = cid_and_len[1] % 129;
        if let Ok(prefix) = prefix_bytes.try_into() {
            contexts.set(cid, AddressContext { prefix, len });
        }
        rest = packet;
    }
    let _ = decompress(rest, src.as_ref(), dst.as_ref(), &contexts);
});
