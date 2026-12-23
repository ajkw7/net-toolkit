//! Whole transfers over a network that loses, repeats, and reorders packets,
//! and what happens to links and transfers whose peer misbehaves or vanishes.

use net_file_transfer::Event;
use net_file_transfer::node::{RnsNode, TransferConfig};
use net_file_transfer::rns::RnsResult;
use net_file_transfer::rns::crypto::{Identity, hex_decode};
use net_file_transfer::rns::interface::{MemoryInterface, PacketInterface};
use net_file_transfer::rns::link::Link;
use net_file_transfer::rns::packet::{Context, DestinationType, Packet, PacketType};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Damages the traffic sent through it, reproducibly.
struct Unreliable {
    inner: Arc<dyn PacketInterface>,
    /// State of the random generator, and a packet held back to be reordered.
    state: Mutex<(u64, Option<Vec<u8>>)>,
    loss_percent: u64,
    cut: Arc<AtomicBool>,
}

impl PacketInterface for Unreliable {
    fn send(&self, raw: &[u8]) -> RnsResult<()> {
        if self.cut.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut guard = self.state.lock().unwrap();
        let mut roll = || {
            guard.0 ^= guard.0 << 13;
            guard.0 ^= guard.0 >> 7;
            guard.0 ^= guard.0 << 17;
            guard.0 % 100
        };
        let (loss, repeat, hold) = (roll(), roll(), roll());
        if loss < self.loss_percent {
            return Ok(());
        }
        if self.loss_percent > 0 && hold < 5 && guard.1.is_none() {
            guard.1 = Some(raw.to_vec());
            return Ok(());
        }
        self.inner.send(raw)?;
        if self.loss_percent > 0 && repeat < 5 {
            self.inner.send(raw)?;
        }
        if let Some(held) = guard.1.take() {
            self.inner.send(&held)?;
        }
        Ok(())
    }

    fn recv_timeout(&self, timeout: Duration) -> RnsResult<Option<Vec<u8>>> {
        self.inner.recv_timeout(timeout)
    }
}

struct Peer {
    node: Arc<RnsNode>,
    events: Receiver<Event>,
    dir: tempfile::TempDir,
}

impl Peer {
    fn start(iface: Arc<dyn PacketInterface>, edit: impl FnOnce(&mut TransferConfig)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = TransferConfig {
            receive_dir: dir.path().join("received"),
            identity_path: dir.path().join("identity"),
            rns_config_dir: dir.path().join("reticulum"),
            chunk_size: 1_048_575,
            max_resource_size: 1 << 30,
            max_concurrent_links: 4,
            identify_sender: true,
            partial_max_age_secs: 0,
            accept_timeout: Duration::from_secs(5),
            interface: Some(iface),
        };
        edit(&mut config);
        let (node, events) = RnsNode::start(config).unwrap();
        Self { node, events, dir }
    }

    /// Waits for the first event that `pick` returns something for.
    fn wait<T>(&self, secs: u64, mut pick: impl FnMut(&Event) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut seen = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(event) = self.events.recv_timeout(left) else {
                unreachable!("event did not arrive; last events: {seen:?}");
            };
            if let Some(found) = pick(&event) {
                return found;
            }
            seen.push(format!("{event:?}"));
            if seen.len() > 5 {
                seen.remove(0);
            }
        }
    }

    /// Waits for the end of a transfer and returns its status.
    fn conclusion(&self, secs: u64) -> String {
        self.wait(secs, |e| match e {
            Event::ResourceConcluded { status, .. } => Some(status.clone()),
            _ => None,
        })
    }

    fn write(&self, name: &str, data: &[u8]) -> std::path::PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    fn received(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.path().join("received").join(name)).unwrap()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.node.shutdown();
    }
}

fn sample(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect()
}

/// Two nodes whose traffic in both directions is damaged.
fn pair(loss_percent: u64, seed: u64) -> (Peer, Peer, Arc<AtomicBool>) {
    let (a, b) = MemoryInterface::pair();
    let cut = Arc::new(AtomicBool::new(false));
    let damage = |inner: Arc<dyn PacketInterface>, seed| {
        Arc::new(Unreliable {
            inner,
            state: Mutex::new((seed, None)),
            loss_percent,
            cut: cut.clone(),
        })
    };
    let a = Peer::start(damage(a, seed), |_| {});
    let b = Peer::start(damage(b, seed + 1000), |_| {});
    (a, b, cut)
}

/// How long the first announce may take, which needs a proof of work.
const STAMP_SECS: u64 = 120;

/// Opens a link from `a` to `b`, as often as it takes.
fn connect(a: &Peer, b: &Peer) -> String {
    let deadline = Instant::now() + Duration::from_secs(STAMP_SECS);
    while Instant::now() < deadline {
        b.node.announce().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let Ok(link) = a.node.open_link(&b.node.destination_hash_hex) else {
            continue;
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        while let Ok(event) = a
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            if matches!(event, Event::LinkEstablished { link_id, .. } if link_id == link) {
                return link;
            }
        }
    }
    unreachable!("no link");
}

fn accept_offer(peer: &Peer, secs: u64) {
    let id = peer.wait(secs, |e| match e {
        Event::ResourceIncoming { resource_id, .. } => Some(resource_id.clone()),
        _ => None,
    });
    peer.node.decide_resource(&id, true).unwrap();
}

#[test]
fn large_file_arrives_with_the_default_chunk_size() {
    let (a, b, _) = pair(0, 1);
    let link = connect(&a, &b);
    let data = sample(5_000_000);
    a.node.send_file(&link, a.write("big.bin", &data)).unwrap();
    accept_offer(&b, 10);
    assert_eq!(b.conclusion(60), "complete");
    assert_eq!(a.conclusion(10), "complete");
    assert!(b.received("big.bin") == data);
}

#[test]
fn files_arrive_despite_loss_repetition_and_reordering() {
    std::thread::scope(|scope| {
        for seed in 1..=12 {
            scope.spawn(move || {
                let (a, b, _) = pair(10, seed);
                let link = connect(&a, &b);
                let data = sample(80_000);
                a.node.send_file(&link, a.write("f.bin", &data)).unwrap();
                accept_offer(&b, 30);
                assert_eq!(b.conclusion(60), "complete", "seed {seed}");
                assert_eq!(a.conclusion(60), "complete", "seed {seed}");
                assert!(b.received("f.bin") == data, "seed {seed}");
            });
        }
    });
}

#[test]
fn long_file_names_and_many_chunks_need_requests_as_resources() {
    let (a, b) = MemoryInterface::pair();
    let a = Peer::start(a, |c| c.chunk_size = 100);
    let b = Peer::start(b, |c| c.chunk_size = 100);
    let link = connect(&a, &b);
    let name = format!("{}.bin", "n".repeat(180));
    let data = sample(20_000);
    // All but one of the 200 chunks are here already, so the list of them is long.
    let path = a.write(&name, &data);
    let id = net_file_transfer::chunked_transfer::file_id_for(&path).unwrap();
    let dir = b.dir.path().join("received");
    for (i, chunk) in data.chunks(100).enumerate().skip(1) {
        net_file_transfer::chunked_transfer::write_chunk(&dir, &id, i as u64, chunk).unwrap();
    }
    a.node.send_file(&link, path).unwrap();
    accept_offer(&b, 10);
    assert_eq!(b.conclusion(20), "complete");
    assert_eq!(a.conclusion(20), "complete");
    assert!(b.received(&name) == data);
}

#[test]
fn closing_a_node_fails_its_transfers_on_the_other_side() {
    let (a, b, _) = pair(0, 1);
    let link = connect(&a, &b);
    let path = a.write("f.bin", &sample(1000));
    a.node.send_file(&link, path).unwrap();
    b.wait(10, |e| {
        matches!(e, Event::ResourceIncoming { .. }).then_some(())
    });
    b.node.shutdown();
    assert_eq!(a.conclusion(5), "failed");
    a.wait(5, |e| matches!(e, Event::LinkClosed { .. }).then_some(()));
    assert!(a.node.send_file(&link, a.write("g.bin", b"x")).is_err());
}

#[test]
fn a_vanished_peer_is_noticed() {
    let (a, b, cut) = pair(0, 1);
    connect(&a, &b);
    // Longer than a link stays open without keepalives.
    std::thread::sleep(Duration::from_secs(25));
    assert!(
        !a.events
            .try_iter()
            .chain(b.events.try_iter())
            .any(|e| matches!(e, Event::LinkClosed { .. })),
        "an idle link must stay open"
    );
    cut.store(true, Ordering::SeqCst);
    a.wait(30, |e| matches!(e, Event::LinkClosed { .. }).then_some(()));
    b.wait(30, |e| matches!(e, Event::LinkClosed { .. }).then_some(()));
}

#[test]
fn half_open_links_do_not_lock_others_out() {
    let (wire, iface) = MemoryInterface::pair();
    let b = Peer::start(iface, |_| {});
    let identity = Identity::load_or_create(&b.dir.path().join("identity")).unwrap();
    let dest = b.node.dest_hash;
    for _ in 0..50 {
        let (_, request) = Link::initiate(dest, identity.public_identity().clone()).unwrap();
        wire.send(&request.to_bytes().unwrap()).unwrap();
    }
    let (mut link, request) = Link::initiate(dest, identity.public_identity().clone()).unwrap();
    wire.send(&request.to_bytes().unwrap()).unwrap();
    let rtt = loop {
        let raw = wire.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        if let Ok(rtt) = link.handle_lrproof(&Packet::from_bytes(&raw).unwrap()) {
            break rtt;
        }
    };
    // Whoever sees the link id can send this, but not close the link with it.
    let forged = |context, data: &[u8]| {
        Packet::new_header1(
            DestinationType::Link,
            PacketType::Data,
            link.link_id,
            context,
            data.to_vec(),
        )
        .to_bytes()
        .unwrap()
    };
    wire.send(&rtt.to_bytes().unwrap()).unwrap();
    b.wait(5, |e| {
        matches!(e, Event::LinkEstablished { .. }).then_some(())
    });
    wire.send(&forged(Context::LinkClose, &link.link_id))
        .unwrap();
    wire.send(&forged(Context::LinkClose, &[])).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !b.events
            .try_iter()
            .any(|e| matches!(e, Event::LinkClosed { .. }))
    );
    wire.send(&link.close().unwrap().to_bytes().unwrap())
        .unwrap();
    b.wait(5, |e| matches!(e, Event::LinkClosed { .. }).then_some(()));
}

#[test]
fn announces_of_other_applications_and_own_ones_are_not_reported() {
    let (wire, iface) = MemoryInterface::pair();
    let b = Peer::start(iface, |_| {});
    let other = Identity::generate().unwrap();
    let announce = |app: &str| {
        let (dest, data) =
            net_file_transfer::rns::announce::Announce::build(&other, app, &["transfer"], None)
                .unwrap();
        let pkt = Packet::new_header1(
            DestinationType::Single,
            PacketType::Announce,
            dest,
            Context::None,
            data,
        );
        (dest, pkt.to_bytes().unwrap())
    };
    b.node.announce().unwrap();
    let own = wire
        .recv_timeout(Duration::from_secs(STAMP_SECS))
        .unwrap()
        .unwrap();
    wire.send(&own).unwrap();
    wire.send(&announce("nomadnetwork").1).unwrap();
    let (dest, ours) = announce("net_file_transfer");
    wire.send(&ours).unwrap();
    let first = b.wait(5, |e| match e {
        Event::AnnounceReceived { dest_hash, .. } => Some(dest_hash.clone()),
        _ => None,
    });
    assert_eq!(hex_decode(&first).unwrap(), dest);
}
