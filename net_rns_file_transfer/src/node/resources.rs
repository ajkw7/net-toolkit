//! Moves resources in both directions and tells [`super::transfer`] about the results.

use super::Core;
use super::state::{Incoming, IncomingKind, LinkKey, Outgoing, OutgoingPurpose, RequestId};
use crate::rns::interface::RouteId;
use crate::rns::packet::{Context, DestinationType, Packet, PacketType};
use crate::rns::resource::{
    CompletedResource, PartOutcome, ReceiverPoll, ResourceAdvertisement, ResourceReceiver,
    ResourceSender, SegmentAssembly, SenderPoll,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Largest request accepted; an offer holds little more than a file name.
const MAX_REQUEST_SIZE: u64 = 64 * 1024;
/// Largest response accepted; one listing every chunk of a huge file is long.
const MAX_RESPONSE_SIZE: u64 = 8 * 1024 * 1024;
/// Room for the metadata sent along with a chunk.
const MAX_CHUNK_METADATA: u64 = 4096;
/// Resources received at once per link.
const MAX_INCOMING: usize = 4;
/// How long to wait for the next segment of a split resource.
const SEGMENT_TIMEOUT: Duration = Duration::from_secs(120);

impl Core {
    /// Encrypts `plain` and sends it over `link`.
    fn send_encrypted(&self, link: &LinkKey, context: Context, plain: &[u8]) {
        let encrypted = {
            let st = self.lock();
            let Some(entry) = st.links.get(link) else {
                return;
            };
            entry.link.encrypt(plain).map(|data| (data, entry.route))
        };
        if let Ok((data, route)) = encrypted {
            let pkt = Packet::new_header1(
                DestinationType::Link,
                PacketType::Data,
                *link,
                context,
                data,
            );
            let _ = self.transmit(&pkt, Some(route));
        }
    }

    // --- Sending ------------------------------------------------------

    /// Sends a request or response that is too long for a single packet.
    pub(super) fn send_control_resource(
        &self,
        link: LinkKey,
        packed: &[u8],
        flag: u8,
        request_id: RequestId,
    ) -> bool {
        let purpose = if flag == crate::rns::resource::FLAG_IS_REQUEST {
            OutgoingPurpose::Request(request_id)
        } else {
            OutgoingPurpose::Response
        };
        self.start_resource(link, purpose, |link_id, key, rtt| {
            ResourceSender::prepare(link_id, key, packed, None, flag, Some(request_id), rtt)
        })
    }

    /// Prepares a resource with `prepare` and advertises it over `link`.
    pub(super) fn start_resource(
        &self,
        link: LinkKey,
        purpose: OutgoingPurpose,
        prepare: impl FnOnce(
            LinkKey,
            &crate::rns::crypto::TokenKey,
            f64,
        ) -> crate::rns::RnsResult<ResourceSender>,
    ) -> bool {
        let prepared = {
            let st = self.lock();
            let Some(entry) = st.links.get(&link) else {
                return false;
            };
            entry
                .link
                .session_key()
                .map(|key| (key, entry.link.rtt_or_default(), entry.route))
        };
        let Ok((key, rtt, route)) = prepared else {
            return false;
        };
        // Encrypting and hashing takes a while, so not with the state locked.
        let Ok(sender) = prepare(link, &key, rtt) else {
            return false;
        };
        let Ok(adv) = sender.build_adv_packet(&key) else {
            return false;
        };
        {
            let mut st = self.lock();
            let wanted = match &purpose {
                OutgoingPurpose::Chunk { resource_id, .. } => st.sends.contains_key(resource_id),
                _ => true,
            };
            if !wanted || !st.links.contains_key(&link) {
                return false;
            }
            st.outgoing
                .insert(sender.hash, Outgoing { sender, purpose });
        }
        let _ = self.transmit(&adv, Some(route));
        true
    }

    pub(super) fn on_resource_request(self: &Arc<Self>, link: LinkKey, plain: &[u8]) {
        let Some(hash) = ResourceSender::requested_resource(plain) else {
            return;
        };
        let (result, route, progress) = {
            let mut st = self.lock();
            let st = &mut *st;
            let Some(entry) = st.links.get(&link) else {
                return;
            };
            let Some(out) = st
                .outgoing
                .get_mut(&hash)
                .filter(|out| out.sender.link_id == link)
            else {
                return;
            };
            let Ok(key) = entry.link.session_key() else {
                return;
            };
            let result = out.sender.handle_request(plain, &key, Instant::now());
            let progress = match &out.purpose {
                OutgoingPurpose::Chunk { resource_id, index } => {
                    Some((resource_id.clone(), *index, out.sender.progress()))
                }
                _ => None,
            };
            (result, entry.route, progress)
        };
        match result {
            Ok(packets) => {
                for pkt in packets {
                    let _ = self.transmit(&pkt, Some(route));
                }
                if let Some((resource_id, index, fraction)) = progress {
                    self.emit_send_progress(&resource_id, index, fraction);
                }
            }
            Err(e) => {
                log::warn!("aborting outgoing resource: {e}");
                self.send_encrypted(&link, Context::ResourceIcl, &hash);
                self.fail_outgoing(&hash);
            }
        }
    }

    pub(super) fn on_resource_proof(self: &Arc<Self>, pkt: &Packet) {
        let Some(hash) = pkt.data.first_chunk::<32>() else {
            return;
        };
        let purpose = {
            let mut st = self.lock();
            // Anyone can send this packet, but only the receiver knows the proof.
            let genuine = st.outgoing.get(hash).is_some_and(|out| {
                out.sender.link_id == pkt.dest_hash && out.sender.verify_proof(&pkt.data)
            });
            if !genuine {
                return;
            }
            if let Some(entry) = st.links.get_mut(&pkt.dest_hash) {
                entry.last_inbound = Instant::now();
            }
            st.outgoing.remove(hash).map(|out| out.purpose)
        };
        if let Some(OutgoingPurpose::Chunk { resource_id, index }) = purpose {
            self.on_chunk_delivered(&resource_id, index);
        }
    }

    /// The receiver does not want the resource.
    pub(super) fn on_receiver_cancel(&self, link: LinkKey, plain: &[u8]) {
        let Some(hash) = plain.first_chunk::<32>() else {
            return;
        };
        let ours = self
            .lock()
            .outgoing
            .get(hash)
            .is_some_and(|out| out.sender.link_id == link);
        if ours {
            self.fail_outgoing(hash);
        }
    }

    fn fail_outgoing(&self, hash: &[u8; 32]) {
        let failed = {
            let mut st = self.lock();
            match st.outgoing.remove(hash).map(|out| out.purpose) {
                Some(OutgoingPurpose::Chunk { resource_id, .. }) => {
                    st.sends.remove(&resource_id).map(|s| s.resource_id)
                }
                Some(OutgoingPurpose::Request(id)) => st
                    .requests
                    .remove(&id)
                    .map(|r| r.purpose.into_resource_id()),
                Some(OutgoingPurpose::Response) | None => None,
            }
        };
        if let Some(resource_id) = failed {
            self.emit_failed(resource_id);
        }
    }

    // --- Receiving ----------------------------------------------------

    pub(super) fn on_resource_adv(&self, link: LinkKey, plain: &[u8]) {
        let Ok(adv) = ResourceAdvertisement::from_bytes(plain) else {
            log::debug!("ignoring malformed resource advertisement");
            return;
        };
        let now = Instant::now();
        let hash = adv.hash;
        let accepted = {
            let mut st = self.lock();
            let limit = self.limit_for(&st, &link, &adv);
            let Some(entry) = st.links.get_mut(&link) else {
                return;
            };
            if let Some(incoming) = entry.incoming.get_mut(&hash) {
                // The sender repeats this until it receives a request.
                let request = incoming.receiver.repeat_first_request(now);
                drop(st);
                if let Some(request) = request {
                    self.send_encrypted(&link, Context::ResourceReq, &request);
                }
                return;
            }
            if let Some(proof) = entry.kept_proof(&hash).cloned() {
                let route = entry.route;
                drop(st);
                let _ = self.transmit(&proof, Some(route));
                return;
            }
            limit.and_then(|(kind, max_size)| {
                let known = entry.assemblies.get(&adv.original_hash);
                let fits = match known {
                    Some(assembly) => assembly.expects(&adv),
                    None => adv.segment_index == 1 && entry.assemblies.len() < MAX_INCOMING,
                };
                if !fits {
                    return None;
                }
                let rtt = entry.link.rtt_or_default();
                let mut receiver =
                    ResourceReceiver::from_adv(link, adv.clone(), max_size, rtt, entry.pace, now)
                        .ok()?;
                if known.is_none() {
                    let assembly = SegmentAssembly::new(&adv, now).ok()?;
                    entry.assemblies.insert(adv.original_hash, assembly);
                }
                let request = receiver.next_request(now);
                entry.incoming.insert(
                    hash,
                    Incoming {
                        kind,
                        receiver,
                        max_size,
                    },
                );
                Some(request)
            })
        };
        match accepted {
            Some(request) => self.send_encrypted(&link, Context::ResourceReq, &request),
            None => self.send_encrypted(&link, Context::ResourceRcl, &hash),
        }
    }

    /// Decides whether an advertised resource is wanted, and how large it may be.
    fn limit_for(
        &self,
        st: &super::state::NodeState,
        link: &LinkKey,
        adv: &ResourceAdvertisement,
    ) -> Option<(IncomingKind, u64)> {
        let entry = st.links.get(link)?;
        if adv.is_request() {
            return Some((IncomingKind::Request, MAX_REQUEST_SIZE));
        }
        if adv.is_response() {
            let pending = st.requests.get(&adv.request_id?)?;
            return (pending.link == *link).then_some((IncomingKind::Response, MAX_RESPONSE_SIZE));
        }
        let expecting = entry.expecting.as_ref()?;
        let busy = entry
            .incoming
            .values()
            .any(|i| i.kind == IncomingKind::Chunk);
        let max_size = self.config.chunk_size.min(expecting.file_size) + MAX_CHUNK_METADATA;
        (!busy).then_some((IncomingKind::Chunk, max_size))
    }

    pub(super) fn on_hashmap_update(&self, link: LinkKey, plain: &[u8]) {
        let Some((hash, update)) = plain.split_first_chunk::<32>() else {
            return;
        };
        let request = {
            let mut st = self.lock();
            let incoming = st
                .links
                .get_mut(&link)
                .and_then(|entry| entry.incoming.get_mut(hash));
            let Some(incoming) = incoming else {
                return;
            };
            incoming
                .receiver
                .handle_hashmap_update(update, Instant::now())
        };
        match request {
            Ok(Some(request)) => self.send_encrypted(&link, Context::ResourceReq, &request),
            Ok(None) => {}
            Err(e) => {
                log::warn!("aborting incoming resource: {e}");
                self.abort_incoming(&link, hash, true);
            }
        }
    }

    pub(super) fn on_resource_part(self: &Arc<Self>, pkt: &Packet) {
        let link = pkt.dest_hash;
        let now = Instant::now();
        let (outcome, hash, progress) = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&link) else {
                return;
            };
            let taken = entry.incoming.iter_mut().find_map(|(hash, incoming)| {
                match incoming.receiver.receive_part(&pkt.data, now) {
                    PartOutcome::Ignored => None,
                    outcome => Some((outcome, *hash, incoming)),
                }
            });
            let Some((outcome, hash, incoming)) = taken else {
                return;
            };
            entry.last_inbound = now;
            let progress = (incoming.kind == IncomingKind::Chunk
                && matches!(outcome, PartOutcome::Request(_)))
            .then(|| incoming.receiver.progress());
            if let Some(expecting) = &mut entry.expecting {
                expecting.last_activity = now;
            }
            (outcome, hash, progress)
        };
        match outcome {
            PartOutcome::Request(request) => {
                self.send_encrypted(&link, Context::ResourceReq, &request);
                if let Some(fraction) = progress {
                    self.emit_receive_progress(&link, fraction);
                }
            }
            PartOutcome::Complete => self.finish_segment(link, &hash),
            PartOutcome::Stored | PartOutcome::Ignored => {}
        }
    }

    /// Verifies a completely received segment and passes the resource on if it
    /// was the last one.
    fn finish_segment(self: &Arc<Self>, link: LinkKey, hash: &[u8; 32]) {
        let taken = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&link) else {
                return;
            };
            let Some(incoming) = entry.incoming.remove(hash) else {
                return;
            };
            entry.pace = Some(incoming.receiver.pace());
            entry
                .link
                .session_key()
                .map(|key| (incoming, key, entry.route))
        };
        let Ok((incoming, key, route)) = taken else {
            return;
        };
        let kind = incoming.kind;
        let original = incoming.receiver.adv.original_hash;
        let segment = match incoming.receiver.finalize(&key, incoming.max_size) {
            Ok(segment) => segment,
            Err(e) => {
                log::warn!("received a corrupt resource: {e}");
                self.reject_segment(link, hash, &original, kind);
                return;
            }
        };
        let joined = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&link) else {
                return;
            };
            let joined = entry
                .assemblies
                .get_mut(&original)
                .map(|a| a.push(&segment.advertisement, &segment.body, Instant::now()));
            if !matches!(joined, Some(Ok(None))) {
                entry.assemblies.remove(&original);
            }
            joined
        };
        match joined {
            Some(Ok(None)) => self.send_proof(link, *hash, &segment.proof, route),
            Some(Ok(Some(resource))) => {
                self.on_resource_complete(link, kind, *hash, resource, &segment.proof, route);
            }
            Some(Err(e)) => {
                log::warn!("received an invalid resource: {e}");
                self.reject_segment(link, hash, &original, kind);
            }
            None => self.reject_segment(link, hash, &original, kind),
        }
    }

    fn on_resource_complete(
        self: &Arc<Self>,
        link: LinkKey,
        kind: IncomingKind,
        hash: [u8; 32],
        resource: CompletedResource,
        proof: &Packet,
        route: RouteId,
    ) {
        match kind {
            IncomingKind::Chunk => {
                // Only acknowledge a chunk that is safely stored.
                if let Some(stored) = self.store_chunk(link, &resource) {
                    self.send_proof(link, hash, proof, route);
                    self.on_chunk_stored(link, stored);
                } else {
                    self.send_encrypted(&link, Context::ResourceRcl, &hash);
                }
            }
            IncomingKind::Request => {
                self.send_proof(link, hash, proof, route);
                let request_id = crate::rns::crypto::truncated_hash(&resource.data);
                self.on_request(link, request_id, &resource.data);
            }
            IncomingKind::Response => {
                self.send_proof(link, hash, proof, route);
                self.on_response(link, &resource.data);
            }
        }
    }

    fn send_proof(&self, link: LinkKey, hash: [u8; 32], proof: &Packet, route: RouteId) {
        if let Some(entry) = self.lock().links.get_mut(&link) {
            entry.keep_proof(hash, proof.clone());
        }
        let _ = self.transmit(proof, Some(route));
    }

    fn reject_segment(
        &self,
        link: LinkKey,
        hash: &[u8; 32],
        original: &[u8; 32],
        kind: IncomingKind,
    ) {
        self.send_encrypted(&link, Context::ResourceRcl, hash);
        if let Some(entry) = self.lock().links.get_mut(&link) {
            entry.assemblies.remove(original);
        }
        if kind == IncomingKind::Chunk {
            self.fail_expecting(&link);
        }
    }

    /// The sender gave up on a resource.
    pub(super) fn on_sender_cancel(&self, link: LinkKey, plain: &[u8]) {
        if let Some(hash) = plain.first_chunk::<32>() {
            self.abort_incoming(&link, hash, false);
        }
    }

    fn abort_incoming(&self, link: &LinkKey, hash: &[u8; 32], tell_sender: bool) {
        let kind = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(link) else {
                return;
            };
            let Some(incoming) = entry.incoming.remove(hash) else {
                return;
            };
            entry
                .assemblies
                .remove(&incoming.receiver.adv.original_hash);
            incoming.kind
        };
        if tell_sender {
            self.send_encrypted(link, Context::ResourceRcl, hash);
        }
        if kind == IncomingKind::Chunk {
            self.fail_expecting(link);
        }
    }

    /// The peer is missing the proof for a resource we received.
    pub(super) fn on_cache_request(&self, pkt: &Packet) {
        let proof = {
            let st = self.lock();
            st.links
                .get(&pkt.dest_hash)
                .and_then(|entry| Some((entry.proof_with_hash(&pkt.data)?.clone(), entry.route)))
        };
        if let Some((proof, route)) = proof {
            let _ = self.transmit(&proof, Some(route));
        }
    }

    // --- Timers -------------------------------------------------------

    pub(super) fn check_resources(&self, now: Instant) {
        self.check_outgoing(now);
        self.check_incoming(now);
    }

    fn check_outgoing(&self, now: Instant) {
        let mut packets = Vec::new();
        let mut timed_out = Vec::new();
        {
            let mut st = self.lock();
            let st = &mut *st;
            for (hash, out) in &mut st.outgoing {
                let Some(entry) = st.links.get(&out.sender.link_id) else {
                    continue;
                };
                match out.sender.poll(now) {
                    SenderPoll::Idle => {}
                    SenderPoll::Readvertise => {
                        let adv = entry
                            .link
                            .session_key()
                            .and_then(|key| out.sender.build_adv_packet(&key));
                        packets.extend(adv.ok().map(|pkt| (pkt, entry.route)));
                    }
                    SenderPoll::QueryProof(pkt) => packets.push((pkt, entry.route)),
                    SenderPoll::TimedOut => timed_out.push((out.sender.link_id, *hash)),
                }
            }
        }
        for (pkt, route) in packets {
            let _ = self.transmit(&pkt, Some(route));
        }
        for (link, hash) in timed_out {
            log::warn!("outgoing resource timed out");
            self.send_encrypted(&link, Context::ResourceIcl, &hash);
            self.fail_outgoing(&hash);
        }
    }

    fn check_incoming(&self, now: Instant) {
        let mut requests = Vec::new();
        let mut timed_out = Vec::new();
        for (link, entry) in &mut self.lock().links {
            for (hash, incoming) in &mut entry.incoming {
                match incoming.receiver.poll(now) {
                    ReceiverPoll::Idle => {}
                    ReceiverPoll::Request(plain) => requests.push((*link, plain)),
                    ReceiverPoll::TimedOut => timed_out.push((*link, *hash)),
                }
            }
            let active: Vec<_> = entry
                .incoming
                .values()
                .map(|i| i.receiver.adv.original_hash)
                .collect();
            entry.assemblies.retain(|original, assembly| {
                active.contains(original) || assembly.idle(now) < SEGMENT_TIMEOUT
            });
        }
        for (link, plain) in requests {
            self.send_encrypted(&link, Context::ResourceReq, &plain);
        }
        for (link, hash) in timed_out {
            log::warn!("incoming resource timed out");
            self.abort_incoming(&link, &hash, true);
        }
        self.expire_transfers(now);
    }
}
