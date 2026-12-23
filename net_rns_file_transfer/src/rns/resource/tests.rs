use super::*;
use std::collections::VecDeque;

const LINK: [u8; TRUNCATED_HASH_LEN] = [7; TRUNCATED_HASH_LEN];
const RTT: f64 = 0.02;
const MAX: u64 = 4 * 1024 * 1024;

fn key() -> TokenKey {
    TokenKey::from_bytes(&[0x42; 64]).unwrap()
}

fn sample(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect()
}

fn sender(data: &[u8], metadata: Option<&Value>) -> ResourceSender {
    ResourceSender::prepare(LINK, &key(), data, metadata, 0, None, RTT).unwrap()
}

fn receiver(adv: &ResourceAdvertisement, now: Instant) -> ResourceReceiver {
    ResourceReceiver::from_adv(LINK, adv.clone(), MAX, RTT, None, now).unwrap()
}

/// A packet on the simulated wire, named for the tests to choose from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Adv,
    Req,
    Part,
    Hmu,
    Proof,
    Query,
}

struct Run {
    segment: CompletedSegment,
    elapsed: Duration,
    parts_sent: usize,
}

/// Runs a transfer over a simulated wire. `lose(kind, nth)` decides whether the
/// nth packet (from 0) of its kind gets lost. `None` if either side gave up.
fn transfer(data: &[u8], mut lose: impl FnMut(Kind, usize) -> bool) -> Option<Run> {
    let key = key();
    let mut tx = sender(data, None);
    let mut rx: Option<ResourceReceiver> = None;
    let mut done: Option<CompletedSegment> = None;
    let start = Instant::now();
    let mut now = start;
    let mut counts: HashMap<u8, usize> = HashMap::new();
    let mut wire: VecDeque<(Instant, Kind, Vec<u8>)> = VecDeque::new();
    let mut send = |wire: &mut VecDeque<_>, now: Instant, kind: Kind, data: Vec<u8>| {
        let nth = counts.entry(kind as u8).or_default();
        if !lose(kind, *nth) {
            wire.push_back((now + Duration::from_millis(10), kind, data));
        }
        *nth += 1;
        *nth
    };
    let mut parts_sent = 0;
    send(&mut wire, now, Kind::Adv, Vec::new());
    for _ in 0..1_000_000 {
        now += Duration::from_millis(1);
        while wire.front().is_some_and(|(at, _, _)| *at <= now) {
            let (_, kind, data) = wire.pop_front()?;
            let mut request = None;
            match kind {
                Kind::Adv if done.is_none() && rx.is_none() => {
                    let mut new = receiver(&tx.advertisement, now);
                    request = Some(new.next_request(now));
                    rx = Some(new);
                }
                Kind::Adv | Kind::Query => {
                    if let Some(done) = &done {
                        send(&mut wire, now, Kind::Proof, done.proof.data.clone());
                    }
                }
                Kind::Req => {
                    assert_eq!(ResourceSender::requested_resource(&data), Some(tx.hash));
                    for pkt in tx.handle_request(&data, &key, now).unwrap() {
                        if pkt.context == Context::ResourceHmu {
                            let plain = Token::decrypt(&key, &pkt.data).unwrap();
                            assert_eq!(plain.get(..32), Some(&tx.hash[..]));
                            send(&mut wire, now, Kind::Hmu, plain.get(32..).unwrap().to_vec());
                        } else {
                            parts_sent = send(&mut wire, now, Kind::Part, pkt.data);
                        }
                    }
                }
                Kind::Hmu => {
                    if let Some(rx) = &mut rx {
                        request = rx.handle_hashmap_update(&data, now).unwrap();
                    }
                }
                Kind::Part => match rx.as_mut().map(|rx| rx.receive_part(&data, now)) {
                    Some(PartOutcome::Request(plain)) => request = Some(plain),
                    Some(PartOutcome::Complete) => {
                        let segment = rx.take()?.finalize(&key, MAX).unwrap();
                        send(&mut wire, now, Kind::Proof, segment.proof.data.clone());
                        done = Some(segment);
                    }
                    _ => {}
                },
                Kind::Proof => {
                    assert!(tx.verify_proof(&data));
                    return Some(Run {
                        segment: done?,
                        elapsed: now - start,
                        parts_sent,
                    });
                }
            }
            if let Some(request) = request {
                send(&mut wire, now, Kind::Req, request);
            }
        }
        match tx.poll(now) {
            SenderPoll::Idle => {}
            SenderPoll::Readvertise => {
                send(&mut wire, now, Kind::Adv, Vec::new());
            }
            SenderPoll::QueryProof(pkt) => {
                if let Some(done) = &done {
                    assert_eq!(pkt.data, done.proof.full_hash());
                }
                send(&mut wire, now, Kind::Query, pkt.data);
            }
            SenderPoll::TimedOut => return None,
        }
        match rx.as_mut().map(|rx| rx.poll(now)) {
            Some(ReceiverPoll::Request(plain)) => {
                send(&mut wire, now, Kind::Req, plain);
            }
            Some(ReceiverPoll::TimedOut) => return None,
            _ => {}
        }
    }
    unreachable!("the transfer neither finished nor failed");
}

#[test]
fn transfers_of_all_sizes_arrive_without_repeating_parts() {
    let boundary = HASHMAP_MAX_LEN * RESOURCE_SDU;
    for len in [
        0,
        1,
        RESOURCE_SDU,
        boundary - 100,
        boundary,
        boundary + RESOURCE_SDU,
        2 * boundary - 60,
        1_000_000,
    ] {
        let data = sample(len);
        let run = transfer(&data, |_, _| false).unwrap();
        assert!(run.segment.body == data, "wrong data for {len} bytes");
        let parts = run.segment.advertisement.parts_count as usize;
        assert_eq!(run.parts_sent, parts, "{len} bytes");
    }
}

#[test]
fn a_fast_link_is_used_with_large_windows() {
    // 2156 parts at a fixed window of 4 would take 539 round trips, 11 s.
    let run = transfer(&sample(1_000_000), |_, _| false).unwrap();
    assert!(run.elapsed < Duration::from_secs(3), "{:?}", run.elapsed);
}

#[test]
fn every_kind_of_packet_may_get_lost() {
    let data = sample(100_000);
    for kind in [Kind::Adv, Kind::Req, Kind::Part, Kind::Hmu, Kind::Proof] {
        for nth in 0..3 {
            let mut lost = false;
            let run = transfer(&data, |k, n| {
                let lose = k == kind
                    && if kind == Kind::Adv {
                        n <= nth
                    } else {
                        n == nth
                    };
                lost |= lose;
                lose
            });
            assert!(
                run.is_some_and(|r| r.segment.body == data),
                "{kind:?} {nth}"
            );
            // There is one proof, and there are two hashmap updates.
            let sent = match kind {
                Kind::Proof => nth < 1,
                Kind::Hmu => nth < 2,
                _ => true,
            };
            assert_eq!(lost, sent, "{kind:?} {nth}");
        }
    }
}

#[test]
fn survives_heavy_random_loss() {
    for seed in 1..=20u64 {
        let mut state = seed;
        let data = sample(150_000);
        let run = transfer(&data, |_, _| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.is_multiple_of(5)
        });
        assert!(run.is_some_and(|r| r.segment.body == data), "seed {seed}");
    }
}

#[test]
fn both_sides_give_up_eventually() {
    assert!(transfer(&sample(5000), |k, _| k == Kind::Adv).is_none());
    assert!(transfer(&sample(5000), |k, _| k == Kind::Part).is_none());
    assert!(transfer(&sample(5000), |k, _| k == Kind::Proof).is_none());

    let now = Instant::now();
    let mut rx = receiver(&sender(&sample(5000), None).advertisement, now);
    rx.next_request(now);
    let mut later = now;
    let gave_up = (0..10_000).any(|_| {
        later += Duration::from_millis(100);
        rx.poll(later) == ReceiverPoll::TimedOut
    });
    assert!(gave_up);
}

#[test]
fn forged_proofs_are_rejected() {
    let tx = sender(b"data", None);
    let mut forged = tx.hash.to_vec();
    assert!(!tx.verify_proof(&forged));
    forged.extend_from_slice(&[0; 32]);
    assert!(!tx.verify_proof(&forged));
    let genuine = proof_packet(LINK, &tx.hash, &tx.expected_proof).data;
    assert!(tx.verify_proof(&genuine));
    let mut long = genuine;
    long.push(0);
    assert!(!tx.verify_proof(&long));
}

#[test]
fn metadata_is_split_off() {
    let meta = Value::Map(vec![("chunk_index".into(), 3.into())]);
    let tx = sender(b"payload", Some(&meta));
    let now = Instant::now();
    let mut rx = receiver(&tx.advertisement, now);
    let part = tx.part_packet(0).unwrap();
    assert_eq!(rx.receive_part(&part.data, now), PartOutcome::Complete);
    let segment = rx.finalize(&key(), MAX).unwrap();
    let mut assembly = SegmentAssembly::new(&segment.advertisement, now).unwrap();
    let resource = assembly
        .push(&segment.advertisement, &segment.body, now)
        .unwrap()
        .unwrap();
    assert_eq!(resource.metadata, Some(meta));
    assert_eq!(resource.data, b"payload");
}

#[test]
fn foreign_and_repeated_parts_are_ignored() {
    let tx = sender(&sample(2000), None);
    let now = Instant::now();
    let mut rx = receiver(&tx.advertisement, now);
    rx.next_request(now);
    let part = tx.part_packet(1).unwrap().data;
    assert_eq!(rx.receive_part(b"junk", now), PartOutcome::Ignored);
    assert_eq!(rx.receive_part(&part, now), PartOutcome::Stored);
    assert_eq!(rx.receive_part(&part, now), PartOutcome::Ignored);
    assert!(rx.finalize(&key(), MAX).is_err());
}

#[test]
fn equal_map_hashes_close_to_each_other_are_refused() {
    let distinct = sample(RESOURCE_SDU * 300);
    let with_repeat_at = |distance: usize| {
        let mut data = distinct.clone();
        data.copy_within(..RESOURCE_SDU, distance * RESOURCE_SDU);
        build_hashmap(&data, &[1, 2, 3, 4]).is_some()
    };
    assert!(!with_repeat_at(1));
    assert!(!with_repeat_at(COLLISION_GUARD_SIZE));
    assert!(with_repeat_at(COLLISION_GUARD_SIZE + 1));
}

#[test]
fn split_resources_are_joined_in_order() {
    let now = Instant::now();
    let first = ResourceAdvertisement {
        data_size: 10,
        total_segments: 2,
        ..sender(b"hello", None).advertisement
    };
    let second = ResourceAdvertisement {
        segment_index: 2,
        hash: [9; 32],
        ..first.clone()
    };
    assert!(SegmentAssembly::new(&second, now).is_err());
    let mut joined = SegmentAssembly::new(&first, now).unwrap();
    assert!(!joined.expects(&second));
    assert!(joined.push(&first, b"hello", now).unwrap().is_none());
    assert!(!joined.expects(&first));
    let foreign = ResourceAdvertisement {
        original_hash: [1; 32],
        ..second.clone()
    };
    assert!(!joined.expects(&foreign));
    let mut too_long = SegmentAssembly::new(&first, now).unwrap();
    too_long.push(&first, b"hello", now).unwrap();
    assert!(too_long.push(&second, b"worlds", now).is_err());
    let resource = joined.push(&second, b"world", now).unwrap().unwrap();
    assert_eq!(resource.data, b"helloworld");
    assert_eq!(resource.hash, first.hash);
}

#[test]
fn advertisements_are_validated() {
    let adv = sender(&sample(3000), None).advertisement;
    let parsed = ResourceAdvertisement::from_bytes(&adv.to_bytes().unwrap()).unwrap();
    assert_eq!(parsed, adv);
    let bad = [
        ResourceAdvertisement {
            parts_count: u64::MAX,
            ..adv.clone()
        },
        ResourceAdvertisement {
            parts_count: 0,
            transfer_size: 0,
            ..adv.clone()
        },
        ResourceAdvertisement {
            hashmap: vec![0; 3],
            ..adv.clone()
        },
        ResourceAdvertisement {
            segment_index: 2,
            ..adv.clone()
        },
    ];
    for adv in bad {
        assert!(ResourceAdvertisement::from_bytes(&adv.to_bytes().unwrap()).is_err());
    }
    let now = Instant::now();
    assert!(ResourceReceiver::from_adv(LINK, adv.clone(), 2999, RTT, None, now).is_err());
    assert!(ResourceReceiver::from_adv(LINK, adv, 3000, RTT, None, now).is_ok());
}

#[test]
fn a_full_advertisement_and_hashmap_update_fit_one_packet() {
    let data = sample(1_048_000);
    let id = Some([0xFF; TRUNCATED_HASH_LEN]);
    let tx = ResourceSender::prepare(LINK, &key(), &data, None, FLAG_IS_REQUEST, id, RTT).unwrap();
    let adv = tx.build_adv_packet(&key()).unwrap();
    assert!(adv.to_bytes().unwrap().len() <= MTU);
    let hmu = tx.hashmap_update(1, &key()).unwrap();
    assert!(hmu.to_bytes().unwrap().len() <= MTU);
}

#[test]
fn a_repeated_advertisement_repeats_the_first_request() {
    let tx = sender(&sample(2000), None);
    let now = Instant::now();
    // With so long a round trip, the timer alone would take a while.
    let slow = 10.0;
    let adv = tx.advertisement.clone();
    let mut rx = ResourceReceiver::from_adv(LINK, adv, MAX, slow, None, now).unwrap();
    let first = rx.next_request(now);
    assert_eq!(rx.poll(now + Duration::from_secs(9)), ReceiverPoll::Idle);
    assert_eq!(rx.repeat_first_request(now), Some(first));
    rx.receive_part(&tx.part_packet(0).unwrap().data, now);
    assert_eq!(rx.repeat_first_request(now), None);
}
