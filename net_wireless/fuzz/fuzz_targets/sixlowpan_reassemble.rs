#![no_main]

use libfuzzer_sys::fuzz_target;
use net_wireless::sixlowpan::{L2Addr, Reassembler};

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
    let mut reassembler = Reassembler::new();
    let mut rest = data;
    while !rest.is_empty() {
        let src = take_l2(&mut rest);
        let dst = take_l2(&mut rest);
        let Some((&len, tail)) = rest.split_first() else {
            break;
        };
        let take = usize::from(len).min(tail.len());
        let (frag, next) = tail.split_at(take);
        rest = next;
        let _ = reassembler.feed(frag, src.as_ref(), dst.as_ref());
    }
});
