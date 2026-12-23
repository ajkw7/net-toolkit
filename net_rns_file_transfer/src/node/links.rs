//! Announces, link establishment, link upkeep, and requests.

use super::state::{LinkKey, PendingRequest, RequestId, RequestPurpose};
use super::{APP_NAME, ASPECT, Core};
use crate::error::{FtError, Result};
use crate::protocol::Event;
use crate::rns::announce::{Announce, Path};
use crate::rns::crypto::{hex_decode, hex_encode};
use crate::rns::interface::RouteId;
use crate::rns::link::{KEEPALIVE_PING, KEEPALIVE_PONG};
use crate::rns::link::{Link, LinkDirection, LinkMessage, LinkState};
use crate::rns::packet::{Context, DestinationType, HeaderType, Packet, PacketType, TransportType};
use crate::rns::resource::FLAG_IS_REQUEST;
use crate::rns::stamp::{
    STAMP_LEN, StampCost, announce_extension, announce_material, find_stamp, is_valid_stamp,
    stamped_link_keys,
};
use rmpv::Value;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How long either side waits for a link handshake to complete.
const LINK_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(15);
/// How long to search for the proof of work a peer asks of link requests.
const LINK_STAMP_TIMEOUT: Duration = Duration::from_secs(8);
/// While pings stay unanswered, they are sent this many times as often: one or
/// two lost packets must not end a link.
const UNANSWERED_PING_DIVISOR: u32 = 4;
/// How much longer than two keepalive intervals a silent link is kept.
const STALE_GRACE: Duration = Duration::from_secs(5);

impl Core {
    pub(super) fn announce(self: &Arc<Self>) -> Result<()> {
        self.announce_wanted.store(true, Ordering::SeqCst);
        if self.stamp.get().is_some() {
            return self.send_wanted_announce();
        }
        if !self.stamp_search_started.swap(true, Ordering::SeqCst) {
            let core = self.clone();
            std::thread::spawn(move || {
                match core.obtain_stamp() {
                    Ok(Some(stamp)) => {
                        let _ = core.stamp.set(stamp);
                        let _ = core.send_wanted_announce();
                    }
                    Ok(None) => {} // shutting down
                    Err(e) => {
                        log::error!("could not compute the announce stamp: {e}");
                        core.stamp_search_started.store(false, Ordering::SeqCst);
                    }
                }
            });
        }
        Ok(())
    }

    fn send_wanted_announce(&self) -> Result<()> {
        let Some(stamp) = self.stamp.get() else {
            return Ok(());
        };
        if !self.announce_wanted.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        // Links are limited in number anyway, so peers need no proof of work.
        let extension = announce_extension(stamp, StampCost::NONE);
        let (dest, payload) =
            Announce::build(&self.identity, APP_NAME, &[ASPECT], Some(&extension))
                .map_err(|e| FtError::Protocol(format!("announce build failed: {e}")))?;
        let pkt = Packet::new_header1(
            DestinationType::Single,
            PacketType::Announce,
            dest,
            Context::None,
            payload,
        );
        self.transmit(&pkt, None)
    }

    /// Loads this identity's announce stamp, or computes and saves it.
    fn obtain_stamp(&self) -> crate::rns::RnsResult<Option<[u8; STAMP_LEN]>> {
        let public_key = self.identity.public_identity().to_bytes();
        let material = announce_material(&self.dest_hash, &public_key, &self.name_hash);
        let mut file = self.config.identity_path.clone().into_os_string();
        file.push(".stamp");
        let saved = std::fs::read(&file)
            .ok()
            .and_then(|raw| <[u8; STAMP_LEN]>::try_from(raw).ok())
            .filter(|stamp| is_valid_stamp(&material, stamp, StampCost::ANNOUNCE));
        if saved.is_some() {
            return Ok(saved);
        }
        let found = find_stamp(&material, StampCost::ANNOUNCE, || self.running())?;
        if let Some(stamp) = &found
            && let Err(e) = std::fs::write(&file, stamp)
        {
            log::warn!("could not save the announce stamp: {e}");
        }
        Ok(found)
    }

    pub(super) fn open_link(&self, dest_hash_hex: &str) -> Result<String> {
        let dest = hex_decode(dest_hash_hex)
            .ok()
            .and_then(|raw| <LinkKey>::try_from(raw).ok())
            .ok_or_else(|| FtError::BadDestinationHash(dest_hash_hex.to_string()))?;
        let peer = self.lock().announces.recall(&dest).cloned();
        let peer = peer.ok_or_else(|| {
            FtError::Protocol(format!(
                "no known identity for {dest_hash_hex}; peer must announce first"
            ))
        })?;
        let cost = peer.link_cost.unwrap_or(StampCost::LINK_DEFAULT);
        let started = Instant::now();
        let in_time = || self.running() && started.elapsed() < LINK_STAMP_TIMEOUT;
        let keys = stamped_link_keys(&dest, cost, in_time)
            .map_err(|e| FtError::Protocol(format!("link key generation failed: {e}")))?
            .ok_or_else(|| {
                FtError::Protocol(format!(
                    "{dest_hash_hex} asks for too much proof of work to open a link"
                ))
            })?;
        let (link, mut request) = Link::initiate_with(dest, peer.identity, keys)
            .map_err(|e| FtError::Protocol(format!("link initiate failed: {e}")))?;
        if let Some(transport_id) = peer.path.transport_id {
            request.header_type = HeaderType::Header2;
            request.transport_type = TransportType::Transport;
            request.transport_id = Some(transport_id);
        }
        let key = link.link_id;
        let route = peer.path.route;
        let id = self.lock().insert_link(link, route, Instant::now());
        if let Err(e) = self.transmit(&request, Some(route)) {
            self.lock().remove_link(&key);
            return Err(e);
        }
        Ok(id)
    }

    pub(super) fn handle_packet(self: &Arc<Self>, pkt: &Packet, route: RouteId) {
        match (pkt.packet_type, pkt.context) {
            (PacketType::Announce, _) => self.on_announce(pkt, route),
            (PacketType::LinkRequest, _) => self.on_link_request(pkt, route),
            (PacketType::Proof, Context::LrProof) => self.on_link_proof(pkt, route),
            (PacketType::Proof, Context::ResourcePrf) => self.on_resource_proof(pkt),
            (PacketType::Data, Context::Keepalive) => self.on_keepalive(pkt),
            (PacketType::Data, Context::CacheRequest) => self.on_cache_request(pkt),
            (PacketType::Data, Context::Resource) => self.on_resource_part(pkt),
            (PacketType::Data, _) => self.on_encrypted(pkt, route),
            _ => {}
        }
    }

    fn on_announce(&self, pkt: &Packet, route: RouteId) {
        if pkt.dest_hash == self.dest_hash {
            return;
        }
        let Ok(ann) = Announce::parse_and_verify(pkt.dest_hash, pkt.context_flag, &pkt.data) else {
            return;
        };
        // A network carries announces of all kinds of applications.
        if ann.name_hash != self.name_hash {
            return;
        }
        let path = Path {
            route,
            transport_id: pkt.transport_id,
            hops: pkt.hops,
        };
        if self.lock().announces.insert(&ann, path, Instant::now()) {
            self.emit(Event::AnnounceReceived {
                dest_hash: hex_encode(&ann.dest_hash),
                app_data: ann.app_data.as_deref().map(hex_encode),
            });
        }
    }

    fn on_link_request(&self, pkt: &Packet, route: RouteId) {
        if pkt.dest_hash != self.dest_hash || self.lock().links.contains_key(&pkt.truncated_hash())
        {
            return;
        }
        let Ok((link, proof)) = Link::accept_request(&self.identity, pkt) else {
            return;
        };
        {
            let mut st = self.lock();
            let inbound = || {
                st.links
                    .values()
                    .filter(|e| e.link.direction == LinkDirection::Inbound)
            };
            if inbound().count() >= self.config.max_concurrent_links {
                // Make room by dropping the oldest handshake that was never
                // completed; established links are left alone.
                let oldest = inbound()
                    .filter(|e| e.link.state == LinkState::Pending)
                    .min_by_key(|e| e.last_inbound)
                    .map(|e| e.link.link_id);
                let Some(oldest) = oldest else {
                    log::warn!(
                        "refusing link: {} are open",
                        self.config.max_concurrent_links
                    );
                    return;
                };
                st.remove_link(&oldest);
            }
            st.insert_link(link, route, Instant::now());
        }
        let _ = self.transmit(&proof, Some(route));
    }

    fn on_link_proof(&self, pkt: &Packet, route: RouteId) {
        let (link_id, rtt_packet) = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&pkt.dest_hash) else {
                return;
            };
            let Ok(rtt_packet) = entry.link.handle_lrproof(pkt) else {
                return;
            };
            entry.route = route;
            entry.last_inbound = Instant::now();
            (entry.id.clone(), rtt_packet)
        };
        let _ = self.transmit(&rtt_packet, Some(route));
        self.emit(Event::LinkEstablished {
            link_id,
            direction: "out".to_string(),
        });
    }

    fn on_keepalive(&self, pkt: &Packet) {
        let reply = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&pkt.dest_hash) else {
                return;
            };
            let expected = match entry.link.direction {
                LinkDirection::Inbound => KEEPALIVE_PING,
                LinkDirection::Outbound => KEEPALIVE_PONG,
            };
            if entry.link.state != LinkState::Active || pkt.data != [expected] {
                return;
            }
            entry.last_inbound = Instant::now();
            (entry.link.direction == LinkDirection::Inbound)
                .then(|| (entry.link.build_keepalive(), entry.route))
        };
        if let Some((pong, route)) = reply {
            let _ = self.transmit(&pong, Some(route));
        }
    }

    /// Handles the packets that are encrypted with a link's session key.
    fn on_encrypted(self: &Arc<Self>, pkt: &Packet, route: RouteId) {
        let key = pkt.dest_hash;
        let mut established = None;
        let plain = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&key) else {
                return;
            };
            let Ok(plain) = entry.link.decrypt(&pkt.data) else {
                return;
            };
            if !entry.seen.insert(pkt.full_hash()) {
                // The peer repeats a request if our response got lost.
                let repeat = (pkt.context == Context::Request)
                    .then(|| entry.kept_response(&pkt.truncated_hash()).cloned())
                    .flatten();
                let route = entry.route;
                drop(st);
                if let Some(response) = repeat {
                    let _ = self.transmit(&response, Some(route));
                }
                return;
            }
            entry.last_inbound = Instant::now();
            entry.route = route;
            if pkt.context == Context::LrRtt {
                let was_pending = entry.link.state == LinkState::Pending;
                if entry.link.handle_lrrtt(pkt).is_ok() && was_pending {
                    established = Some(entry.id.clone());
                }
            } else if entry.link.confirm() {
                established = Some(entry.id.clone());
            }
            if pkt.context == Context::LinkIdentify {
                let _ = entry.link.handle_identify(pkt);
            }
            plain
        };
        if let Some(link_id) = established {
            self.emit(Event::LinkEstablished {
                link_id,
                direction: "in".to_string(),
            });
        }
        match pkt.context {
            Context::LinkClose if plain == key => self.drop_link(&key),
            Context::Request => self.on_request(key, pkt.truncated_hash(), &plain),
            Context::Response => self.on_response(key, &plain),
            Context::ResourceAdv => self.on_resource_adv(key, &plain),
            Context::ResourceReq => self.on_resource_request(key, &plain),
            Context::ResourceHmu => self.on_hashmap_update(key, &plain),
            Context::ResourceIcl => self.on_sender_cancel(key, &plain),
            Context::ResourceRcl => self.on_receiver_cancel(key, &plain),
            _ => {}
        }
    }

    /// Forgets a link that ended, and reports it and its transfers.
    fn drop_link(&self, key: &LinkKey) {
        let Some((entry, failed)) = self.lock().remove_link(key) else {
            return;
        };
        for resource_id in failed {
            self.emit_failed(resource_id);
        }
        // A handshake a peer never completed was not reported as a link either.
        if entry.link.state != LinkState::Pending || entry.link.direction == LinkDirection::Outbound
        {
            self.emit(Event::LinkClosed { link_id: entry.id });
        }
    }

    pub(super) fn close_all_links(&self) {
        let goodbyes: Vec<_> = {
            let mut st = self.lock();
            st.links
                .values_mut()
                .filter_map(|e| Some((e.link.close()?, e.route)))
                .collect()
        };
        for (pkt, route) in goodbyes {
            let _ = self.transmit(&pkt, Some(route));
        }
    }

    /// Ends handshakes and links that timed out, and keeps the others alive.
    pub(super) fn check_links(&self, now: Instant) {
        let mut packets = Vec::new();
        let mut ended = Vec::new();
        for (key, entry) in &mut self.lock().links {
            if entry.link.state != LinkState::Active {
                if entry.link.age(now) >= LINK_ESTABLISH_TIMEOUT {
                    ended.push(*key);
                }
                continue;
            }
            let interval = entry.link.keepalive_interval();
            let silent = now.saturating_duration_since(entry.last_inbound);
            let grace = STALE_GRACE + Duration::from_secs_f64(entry.link.rtt_or_default() * 4.0);
            if silent >= interval * 2 + grace {
                packets.extend(entry.link.close().map(|pkt| (pkt, entry.route)));
                ended.push(*key);
            } else if entry.link.direction == LinkDirection::Outbound
                && silent >= interval
                && now.saturating_duration_since(entry.last_keepalive)
                    >= interval / UNANSWERED_PING_DIVISOR
            {
                entry.last_keepalive = now;
                packets.push((entry.link.build_keepalive(), entry.route));
            }
        }
        for (pkt, route) in packets {
            let _ = self.transmit(&pkt, Some(route));
        }
        for key in ended {
            self.drop_link(&key);
        }
    }

    /// Sends a request. If this fails, the id of its transfer is returned.
    pub(super) fn send_request(
        &self,
        link: LinkKey,
        path: &str,
        data: Value,
        purpose: RequestPurpose,
        timeout: Duration,
    ) -> std::result::Result<(), String> {
        let now = Instant::now();
        let (request, route) = {
            let mut st = self.lock();
            let Some(entry) = st
                .links
                .get(&link)
                .filter(|e| e.link.state == LinkState::Active)
            else {
                return Err(purpose.into_resource_id());
            };
            let Ok(request) = entry.link.encode_request(path, data) else {
                return Err(purpose.into_resource_id());
            };
            let route = entry.route;
            let rtt = Duration::from_secs_f64(entry.link.rtt_or_default());
            // The measured time may be far too long, if the handshake was held
            // up; there must be time for several attempts in any case.
            let resend_every = (rtt * 6).max(Duration::from_secs(2)).min(timeout / 5);
            // Registered before sending, as the response may arrive right away.
            st.requests.insert(
                request.request_id,
                PendingRequest {
                    link,
                    purpose,
                    deadline: now + timeout,
                    packet: match &request.body {
                        LinkMessage::Packet(pkt) => Some(pkt.clone()),
                        LinkMessage::Resource(_) => None,
                    },
                    resend_every,
                    next_resend: now + resend_every,
                },
            );
            (request, route)
        };
        match request.body {
            LinkMessage::Packet(pkt) => {
                let _ = self.transmit(&pkt, Some(route));
                Ok(())
            }
            LinkMessage::Resource(packed) => {
                let id = request.request_id;
                if self.send_control_resource(link, &packed, FLAG_IS_REQUEST, id) {
                    return Ok(());
                }
                let request = self.lock().requests.remove(&id);
                request.map_or(Ok(()), |r| Err(r.purpose.into_resource_id()))
            }
        }
    }

    pub(super) fn send_response(&self, link: LinkKey, request_id: RequestId, data: Value) {
        let (message, route) = {
            let mut st = self.lock();
            let Some(entry) = st.links.get_mut(&link) else {
                return;
            };
            let Ok(message) = entry.link.encode_response(request_id, data) else {
                return;
            };
            if let LinkMessage::Packet(pkt) = &message {
                entry.keep_response(request_id, pkt.clone());
            }
            (message, entry.route)
        };
        match message {
            LinkMessage::Packet(pkt) => {
                let _ = self.transmit(&pkt, Some(route));
            }
            LinkMessage::Resource(packed) => {
                let flag = crate::rns::resource::FLAG_IS_RESPONSE;
                self.send_control_resource(link, &packed, flag, request_id);
            }
        }
    }

    pub(super) fn on_response(self: &Arc<Self>, link: LinkKey, plain: &[u8]) {
        let Ok((request_id, data)) = Link::decode_response(plain) else {
            return;
        };
        let purpose = {
            let mut st = self.lock();
            if st.requests.get(&request_id).is_none_or(|r| r.link != link) {
                return;
            }
            st.requests.remove(&request_id).map(|r| r.purpose)
        };
        match purpose {
            Some(RequestPurpose::Offer(send)) => self.on_offer_response(send, &data),
            Some(RequestPurpose::Check(check)) => self.on_check_response(check, Some(&data)),
            None => {}
        }
    }

    /// Repeats unanswered requests, gives up on those past their deadline, and
    /// sends the delivery checks that are due.
    pub(super) fn check_requests(self: &Arc<Self>, now: Instant) {
        let (repeats, expired, checks) = {
            let mut st = self.lock();
            let expired: Vec<_> = st
                .requests
                .extract_if(|_, r| now >= r.deadline)
                .map(|(_, r)| r.purpose)
                .collect();
            let checks: Vec<_> = st
                .delayed_checks
                .extract_if(.., |(at, _)| now >= *at)
                .map(|(_, check)| check)
                .collect();
            let st = &mut *st;
            let mut repeats = Vec::new();
            for request in st.requests.values_mut() {
                if now < request.next_resend {
                    continue;
                }
                request.next_resend = now + request.resend_every;
                if let Some(pkt) = &request.packet
                    && let Some(entry) = st.links.get(&request.link)
                {
                    repeats.push((pkt.clone(), entry.route));
                }
            }
            (repeats, expired, checks)
        };
        for (pkt, route) in repeats {
            let _ = self.transmit(&pkt, Some(route));
        }
        for purpose in expired {
            match purpose {
                RequestPurpose::Offer(send) => self.emit_failed(send.resource_id),
                RequestPurpose::Check(check) => self.on_check_response(check, None),
            }
        }
        for check in checks {
            self.confirm_delivery(check);
        }
    }
}
