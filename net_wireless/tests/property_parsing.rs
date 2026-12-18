//! Property tests for the parsers that run directly on untrusted wire
//! bytes (as opposed to modules like `cellular`/`spinel` that parse
//! through a `Read` transport and are exercised by their own unit
//! tests). Every parser here must survive arbitrary input without
//! panicking, and a few have a stronger round-trip property.

use net_wireless::ash::Frame as AshFrame;
use net_wireless::hdlc::{stuff, unstuff};
use net_wireless::lorawan::{Key128, parse_data_message, parse_join_accept, parse_join_request};
use net_wireless::sixlowpan::{
    AddressContext, AddressContexts, L2Addr, Reassembler, decompress, fragment,
};
use proptest::prelude::*;

fn l2_addr() -> impl Strategy<Value = L2Addr> {
    prop_oneof![
        any::<[u8; 8]>().prop_map(L2Addr::Extended),
        any::<[u8; 2]>().prop_map(L2Addr::Short),
    ]
}

proptest! {
    #[test]
    fn sixlowpan_decompress_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..64),
        src in proptest::option::of(l2_addr()),
        dst in proptest::option::of(l2_addr()),
    ) {
        let _ = decompress(&data, src.as_ref(), dst.as_ref(), &AddressContexts::new());
    }

    #[test]
    fn sixlowpan_reassembler_feed_never_panics(
        frag in prop::collection::vec(any::<u8>(), 0..32),
        src in proptest::option::of(l2_addr()),
        dst in proptest::option::of(l2_addr()),
    ) {
        let mut reassembler = Reassembler::new();
        let _ = reassembler.feed(&frag, src.as_ref(), dst.as_ref());
    }

    #[test]
    fn sixlowpan_fragment_never_panics(
        datagram in prop::collection::vec(any::<u8>(), 0..2100),
        mtu in 0usize..300,
        tag in any::<u16>(),
    ) {
        let _ = fragment(&datagram, mtu, tag);
    }

    /// A datagram `fragment()` successfully splits must be recoverable by
    /// feeding every piece back through `Reassembler::feed`, in order.
    #[test]
    fn sixlowpan_fragment_then_reassemble_round_trips(
        datagram in prop::collection::vec(any::<u8>(), 1..600),
        mtu in 13usize..64,
        tag in any::<u16>(),
    ) {
        if let Ok(frags) = fragment(&datagram, mtu, tag) {
            let mut reassembler = Reassembler::new();
            let mut result = None;
            for frag in &frags {
                if let Ok(Some(full)) = reassembler.feed(frag, None, None) {
                    result = Some(full);
                }
            }
            if frags.len() > 1 {
                prop_assert_eq!(result, Some(datagram));
            }
        }
    }

    #[test]
    fn lorawan_parse_join_request_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..64),
        key in any::<Key128>(),
    ) {
        let _ = parse_join_request(&key, &data);
    }

    #[test]
    fn lorawan_parse_join_accept_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..64),
        key in any::<Key128>(),
    ) {
        let _ = parse_join_accept(&key, &data);
    }

    #[test]
    fn lorawan_parse_data_message_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..80),
        nwk_skey in any::<Key128>(),
        app_skey in any::<Key128>(),
        fcnt in any::<u32>(),
    ) {
        let _ = parse_data_message(&data, &nwk_skey, &app_skey, fcnt);
    }

    #[test]
    fn hdlc_unstuff_never_panics(framed in prop::collection::vec(any::<u8>(), 0..128)) {
        let _ = unstuff(&framed);
    }

    #[test]
    fn hdlc_stuff_then_unstuff_round_trips(payload in prop::collection::vec(any::<u8>(), 0..128)) {
        let framed = stuff(&payload);
        prop_assert_eq!(unstuff(&framed).unwrap(), payload);
    }

    #[test]
    fn sixlowpan_decompress_with_contexts_never_panics(
        data in prop::collection::vec(any::<u8>(), 0..64),
        src in proptest::option::of(l2_addr()),
        dst in proptest::option::of(l2_addr()),
        prefix in any::<[u8; 16]>(),
        len in 0u8..=128,
    ) {
        let mut contexts = AddressContexts::new();
        contexts.set(0, AddressContext { prefix, len });
        contexts.set(1, AddressContext { prefix: [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 64 });
        let _ = decompress(&data, src.as_ref(), dst.as_ref(), &contexts);
    }

    #[test]
    fn ash_frame_decode_never_panics(stuffed in prop::collection::vec(any::<u8>(), 0..128)) {
        let _ = AshFrame::decode(&stuffed);
    }
}
