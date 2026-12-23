//! Everything a node keeps track of, guarded by one lock.

use crate::rns::TRUNCATED_HASH_LEN;
use crate::rns::announce::AnnounceCache;
use crate::rns::interface::RouteId;
use crate::rns::link::Link;
use crate::rns::packet::Packet;
use crate::rns::resource::{LinkPace, ResourceReceiver, ResourceSender, SegmentAssembly};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

const MAX_COMPLETED_TRACKED: usize = 1024;
const MAX_SEEN_PACKETS: usize = 1024;
/// Recent answers and proofs kept per link to repeat if they got lost.
const MAX_KEPT_REPLIES: usize = 8;

pub(super) type LinkKey = [u8; TRUNCATED_HASH_LEN];
pub(super) type RequestId = [u8; TRUNCATED_HASH_LEN];
pub(super) type ResourceHash = [u8; 32];

/// A file being received.
pub(super) struct ExpectingTransfer {
    pub file_id: String,
    pub file_name: String,
    pub file_size: u64,
    pub chunk_count: u64,
    pub resource_id: String,
    pub received: HashSet<u64>,
    pub bytes_received: u64,
    pub last_activity: Instant,
}

/// A file being sent.
#[derive(Clone)]
pub(super) struct ChunkedSend {
    pub resource_id: String,
    pub link: LinkKey,
    pub file_path: PathBuf,
    pub file_id: String,
    pub chunk_size: u64,
    pub chunk_count: u64,
    pub to_send: VecDeque<u64>,
}

/// The question whether a file we sent has arrived completely.
#[derive(Clone)]
pub(super) struct DeliveryCheck {
    pub resource_id: String,
    pub link: LinkKey,
    pub file_id: String,
    pub chunk_count: u64,
    pub attempt: u32,
    /// Since when the receiver has been busy reassembling the file.
    pub assembling_since: Option<Instant>,
}

pub(super) enum RequestPurpose {
    Offer(ChunkedSend),
    Check(DeliveryCheck),
}

impl RequestPurpose {
    pub fn into_resource_id(self) -> String {
        match self {
            Self::Offer(send) => send.resource_id,
            Self::Check(check) => check.resource_id,
        }
    }
}

/// A request waiting for its response.
pub(super) struct PendingRequest {
    pub link: LinkKey,
    pub purpose: RequestPurpose,
    pub deadline: Instant,
    /// The request packet, unless it was sent as a resource.
    pub packet: Option<Packet>,
    pub resend_every: Duration,
    pub next_resend: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncomingKind {
    Request,
    Response,
    Chunk,
}

pub(super) struct Incoming {
    pub kind: IncomingKind,
    pub receiver: ResourceReceiver,
    /// Limit on the size of the whole resource.
    pub max_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OutgoingPurpose {
    Chunk { resource_id: String, index: u64 },
    Request(RequestId),
    Response,
}

pub(super) struct Outgoing {
    pub sender: ResourceSender,
    pub purpose: OutgoingPurpose,
}

/// Bounded memory of packets already handled, against replays.
#[derive(Default)]
pub(super) struct SeenPackets {
    order: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
}

impl SeenPackets {
    /// Returns whether `hash` was not seen before.
    pub fn insert(&mut self, hash: [u8; 32]) -> bool {
        if !self.set.insert(hash) {
            return false;
        }
        self.order.push_back(hash);
        if self.order.len() > MAX_SEEN_PACKETS
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        true
    }
}

/// A link and all that ends with it.
pub(super) struct LinkEntry {
    pub id: String,
    pub link: Link,
    pub route: RouteId,
    pub last_inbound: Instant,
    pub last_keepalive: Instant,
    pub seen: SeenPackets,
    pub pace: Option<LinkPace>,
    /// Resources being received, by segment hash.
    pub incoming: HashMap<ResourceHash, Incoming>,
    /// Resources being joined from segments, by the hash of their first one.
    pub assemblies: HashMap<ResourceHash, SegmentAssembly>,
    responses: VecDeque<(RequestId, Packet)>,
    proofs: VecDeque<(ResourceHash, Packet)>,
    pub expecting: Option<ExpectingTransfer>,
    /// File id of an offer that is still being decided on.
    pub pending_offer: Option<String>,
}

impl LinkEntry {
    pub fn new(id: String, link: Link, route: RouteId, now: Instant) -> Self {
        Self {
            id,
            link,
            route,
            last_inbound: now,
            last_keepalive: now,
            seen: SeenPackets::default(),
            pace: None,
            incoming: HashMap::new(),
            assemblies: HashMap::new(),
            responses: VecDeque::new(),
            proofs: VecDeque::new(),
            expecting: None,
            pending_offer: None,
        }
    }

    pub fn keep_response(&mut self, request_id: RequestId, packet: Packet) {
        if self.responses.len() >= MAX_KEPT_REPLIES {
            self.responses.pop_front();
        }
        self.responses.push_back((request_id, packet));
    }

    pub fn kept_response(&self, request_id: &RequestId) -> Option<&Packet> {
        self.responses
            .iter()
            .find(|(id, _)| id == request_id)
            .map(|(_, pkt)| pkt)
    }

    pub fn keep_proof(&mut self, resource: ResourceHash, packet: Packet) {
        if self.proofs.len() >= MAX_KEPT_REPLIES {
            self.proofs.pop_front();
        }
        self.proofs.push_back((resource, packet));
    }

    pub fn kept_proof(&self, resource: &ResourceHash) -> Option<&Packet> {
        self.proofs
            .iter()
            .find(|(hash, _)| hash == resource)
            .map(|(_, pkt)| pkt)
    }

    pub fn proof_with_hash(&self, packet_hash: &[u8]) -> Option<&Packet> {
        self.proofs
            .iter()
            .map(|(_, pkt)| pkt)
            .find(|pkt| pkt.full_hash() == packet_hash)
    }
}

#[derive(Default)]
pub(super) struct NodeState {
    next_id: u64,
    pub announces: AnnounceCache,
    pub links: HashMap<LinkKey, LinkEntry>,
    pub link_ids: HashMap<String, LinkKey>,
    /// Where to deliver the decision on each incoming offer.
    pub decisions: HashMap<String, SyncSender<bool>>,
    /// Files whose chunks are being sent, by resource id.
    pub sends: HashMap<String, ChunkedSend>,
    pub outgoing: HashMap<ResourceHash, Outgoing>,
    pub requests: HashMap<RequestId, PendingRequest>,
    /// Delivery checks to be repeated at some time.
    pub delayed_checks: Vec<(Instant, DeliveryCheck)>,
    completed_order: VecDeque<(LinkKey, String)>,
    pub completed: HashSet<(LinkKey, String)>,
    pub finalizing: HashSet<(LinkKey, String)>,
}

impl NodeState {
    pub fn new_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}_{}", self.next_id)
    }

    pub fn insert_link(&mut self, link: Link, route: RouteId, now: Instant) -> String {
        let id = self.new_id("link");
        let key = link.link_id;
        self.link_ids.insert(id.clone(), key);
        self.links
            .insert(key, LinkEntry::new(id.clone(), link, route, now));
        id
    }

    pub fn record_completed(&mut self, link: LinkKey, file_id: String) {
        let key = (link, file_id);
        if !self.completed.insert(key.clone()) {
            return;
        }
        self.completed_order.push_back(key);
        if self.completed_order.len() > MAX_COMPLETED_TRACKED
            && let Some(oldest) = self.completed_order.pop_front()
        {
            self.completed.remove(&oldest);
        }
    }

    pub fn active_file_ids(&self) -> HashSet<String> {
        let expecting = self
            .links
            .values()
            .filter_map(|l| l.expecting.as_ref().map(|e| &e.file_id));
        let offered = self.links.values().filter_map(|l| l.pending_offer.as_ref());
        let finalizing = self.finalizing.iter().map(|(_, file_id)| file_id);
        expecting
            .chain(offered)
            .chain(finalizing)
            .cloned()
            .collect()
    }

    /// Forgets a link and everything belonging to it. Returns the entry and
    /// the ids of the transfers that thereby failed.
    pub fn remove_link(&mut self, key: &LinkKey) -> Option<(LinkEntry, Vec<String>)> {
        let mut entry = self.links.remove(key)?;
        self.link_ids.remove(&entry.id);
        let mut failed: Vec<String> = Vec::new();
        failed.extend(entry.expecting.take().map(|e| e.resource_id));
        self.outgoing.retain(|_, out| out.sender.link_id != *key);
        failed.extend(
            self.sends
                .extract_if(|_, send| send.link == *key)
                .map(|(resource_id, _)| resource_id),
        );
        failed.extend(
            self.requests
                .extract_if(|_, req| req.link == *key)
                .map(|(_, req)| req.purpose.into_resource_id()),
        );
        failed.extend(
            self.delayed_checks
                .extract_if(.., |(_, check)| check.link == *key)
                .map(|(_, check)| check.resource_id),
        );
        Some((entry, failed))
    }
}
