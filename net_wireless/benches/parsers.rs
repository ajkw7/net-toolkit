use criterion::{Criterion, criterion_group, criterion_main};
use net_wireless::hdlc::{stuff, unstuff};
use net_wireless::lorawan::cipher_frm_payload;
use net_wireless::sixlowpan::{AddressContexts, Ipv6Header, compress, decompress};
use std::hint::black_box;
use std::net::Ipv6Addr;

fn sample_header() -> Ipv6Header {
    Ipv6Header {
        traffic_class: 0,
        flow_label: 0,
        next_header: 17,
        hop_limit: 64,
        src: Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4),
        dst: Ipv6Addr::new(0xfe80, 0, 0, 0, 5, 6, 7, 8),
    }
}

fn sixlowpan_compress(c: &mut Criterion) {
    let header = sample_header();
    let payload = vec![0xABu8; 64];
    let contexts = AddressContexts::new();
    c.bench_function("sixlowpan::compress 64B payload", |b| {
        b.iter(|| {
            compress(
                black_box(&header),
                black_box(&payload),
                None,
                None,
                &contexts,
            )
        })
    });
}

fn sixlowpan_decompress(c: &mut Criterion) {
    let header = sample_header();
    let payload = vec![0xABu8; 64];
    let contexts = AddressContexts::new();
    let compressed = compress(&header, &payload, None, None, &contexts);
    c.bench_function("sixlowpan::decompress 64B payload", |b| {
        b.iter(|| decompress(black_box(&compressed), None, None, &contexts))
    });
}

fn lorawan_cipher(c: &mut Criterion) {
    let key = [0x42u8; 16];
    let payload = vec![0xCDu8; 200];
    c.bench_function("lorawan::cipher_frm_payload 200B", |b| {
        b.iter(|| {
            cipher_frm_payload(
                black_box(&key),
                black_box([1, 2, 3, 4]),
                black_box(1),
                black_box(true),
                black_box(&payload),
            )
        })
    });
}

fn hdlc_stuffing(c: &mut Criterion) {
    // Half flag/escape bytes, half plain — a worst-case-ish mix for the
    // byte-stuffing loop rather than an all-plain best case.
    let payload: Vec<u8> = (0..256u16)
        .map(|i| if i % 2 == 0 { 0x7E } else { i as u8 })
        .collect();
    c.bench_function("hdlc::stuff 256B", |b| {
        b.iter(|| stuff(black_box(&payload)))
    });

    let framed = stuff(&payload);
    c.bench_function("hdlc::unstuff 256B", |b| {
        b.iter(|| unstuff(black_box(&framed)))
    });
}

criterion_group!(
    benches,
    sixlowpan_compress,
    sixlowpan_decompress,
    lorawan_cipher,
    hdlc_stuffing
);
criterion_main!(benches);
