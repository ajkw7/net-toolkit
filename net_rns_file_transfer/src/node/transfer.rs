//! The file transfer protocol on top of links: a file is offered with a
//! `file_offer` request, sent as one resource per chunk, and its arrival
//! confirmed with `file_check` requests.

use super::Core;
use super::state::{
    ChunkedSend, DeliveryCheck, ExpectingTransfer, LinkKey, OutgoingPurpose, RequestId,
    RequestPurpose,
};
use crate::chunked_transfer::{self, FinalizeError};
use crate::error::{FtError, Result};
use crate::protocol::Event;
use crate::rns::link::Link;
use crate::rns::resource::{CompletedResource, ResourceSender};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::{Duration, Instant};

const FILE_OFFER: &str = "file_offer";
const FILE_CHECK: &str = "file_check";

/// Beyond the receiver's own time limit for a decision on an offer.
const FILE_OFFER_MARGIN: Duration = Duration::from_secs(15);
const FILE_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// How often to ask a receiver that answers it does not have the file yet: a
/// busy one can take a while from acknowledging the last chunk to saving it.
const FILE_CHECK_ATTEMPTS: u32 = 20;
/// How many of these attempts a check without any answer uses up.
const UNANSWERED_CHECK_WEIGHT: u32 = 4;
const FILE_CHECK_INTERVAL: Duration = Duration::from_millis(500);
/// How long the receiver may keep reporting that it is still assembling a file.
const FILE_ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(1800);
/// How long an offer whose chunks are all here already is held up by
/// assembling them, before the sender is told to follow it by `file_check`.
const OFFER_FINALIZE_WAIT: Duration = Duration::from_secs(5);
/// How long a transfer may go without any data arriving.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_OFFER_FILENAME_LEN: usize = 1024;

/// A valid `file_offer`.
struct Offer {
    file_id: String,
    file_name: String,
    file_size: u64,
    chunk_count: u64,
}

/// A chunk that was written to disk.
pub(super) struct StoredChunk {
    resource_id: String,
    index: u64,
    received: u64,
    chunk_count: u64,
    /// Set once this was the last chunk.
    finished: Option<Offer>,
}

impl Core {
    // --- Sending ------------------------------------------------------

    pub(super) fn send_file(self: &Arc<Self>, link_id: &str, file_path: PathBuf) -> Result<String> {
        if !file_path.is_file() {
            return Err(FtError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("file not found: {}", file_path.display()),
            )));
        }
        let (link, resource_id) = {
            let mut st = self.lock();
            let link = *st
                .link_ids
                .get(link_id)
                .ok_or_else(|| FtError::Protocol(format!("unknown link_id {link_id}")))?;
            (link, st.new_id("res"))
        };
        let core = self.clone();
        let id = resource_id.clone();
        // Hashing a large file takes a while.
        thread::spawn(move || {
            if !core.offer_file(&id, link, file_path) {
                core.emit_failed(id);
            }
        });
        Ok(resource_id)
    }

    fn offer_file(&self, resource_id: &str, link: LinkKey, file_path: PathBuf) -> bool {
        let chunk_size = self.config.chunk_size;
        let (Ok(file_id), Ok(meta)) = (
            chunked_transfer::file_id_for(&file_path),
            std::fs::metadata(&file_path),
        ) else {
            return false;
        };
        let file_size = meta.len();
        let Ok(chunk_count) = chunked_transfer::chunk_count_for(file_size, chunk_size) else {
            return false;
        };
        let file_name = file_path
            .file_name()
            .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());

        if self.config.identify_sender {
            let identify = {
                let st = self.lock();
                st.links
                    .get(&link)
                    .and_then(|e| Some((e.link.build_identify(&self.identity).ok()?, e.route)))
            };
            if let Some((pkt, route)) = identify {
                let _ = self.transmit(&pkt, Some(route));
            }
        }

        let payload = rmpv::Value::Map(vec![
            ("file_id".into(), file_id.clone().into()),
            ("file_name".into(), file_name.into()),
            ("file_size".into(), file_size.into()),
            ("chunk_count".into(), chunk_count.into()),
        ]);
        let send = ChunkedSend {
            resource_id: resource_id.to_string(),
            link,
            file_path,
            file_id,
            chunk_size,
            chunk_count,
            to_send: VecDeque::new(),
        };
        let timeout = self.config.accept_timeout + FILE_OFFER_MARGIN;
        self.send_request(
            link,
            FILE_OFFER,
            payload,
            RequestPurpose::Offer(send),
            timeout,
        )
        .is_ok()
    }

    pub(super) fn on_offer_response(self: &Arc<Self>, mut send: ChunkedSend, data: &rmpv::Value) {
        if map_get_bool(data, "accept") != Some(true) {
            self.emit_failed(send.resource_id);
            return;
        }
        let have: HashSet<u64> = map_get_u64_vec(data, "have_chunks")
            .unwrap_or_default()
            .into_iter()
            .collect();
        send.to_send = (0..send.chunk_count)
            .filter(|i| !have.contains(i))
            .collect();
        if send.to_send.is_empty() {
            self.confirm_delivery(DeliveryCheck::of(&send));
            return;
        }
        let resource_id = send.resource_id.clone();
        {
            let mut st = self.lock();
            if !st.links.contains_key(&send.link) {
                drop(st);
                self.emit_failed(resource_id);
                return;
            }
            st.sends.insert(resource_id.clone(), send);
        }
        self.send_next_chunk(&resource_id);
    }

    fn send_next_chunk(&self, resource_id: &str) {
        let Some(send) = self.lock().sends.get(resource_id).cloned() else {
            return;
        };
        let Some(&index) = send.to_send.front() else {
            return;
        };
        let started = match chunked_transfer::chunk_bytes(&send.file_path, index, send.chunk_size) {
            Ok(bytes) => {
                let meta = rmpv::Value::Map(vec![
                    ("chunk_index".into(), index.into()),
                    ("file_id".into(), send.file_id.into()),
                ]);
                let purpose = OutgoingPurpose::Chunk {
                    resource_id: resource_id.to_string(),
                    index,
                };
                self.start_resource(send.link, purpose, |link, key, rtt| {
                    ResourceSender::prepare(link, key, &bytes, Some(&meta), 0, None, rtt)
                })
            }
            Err(e) => {
                log::warn!("could not read chunk {index}: {e}");
                false
            }
        };
        if !started && self.lock().sends.remove(resource_id).is_some() {
            self.emit_failed(resource_id.to_string());
        }
    }

    pub(super) fn emit_send_progress(&self, resource_id: &str, index: u64, fraction: f64) {
        let Some((done, count)) = self.lock().sends.get(resource_id).map(|s| {
            let done = s.chunk_count.saturating_sub(s.to_send.len() as u64);
            (done, s.chunk_count)
        }) else {
            return;
        };
        self.emit_progress(
            resource_id.to_string(),
            done as f64 + fraction,
            count,
            Some(index),
            fraction,
        );
    }

    fn emit_progress(
        &self,
        resource_id: String,
        chunks_done: f64,
        chunk_count: u64,
        chunk_index: Option<u64>,
        chunk_progress: f64,
    ) {
        self.emit(Event::ResourceProgress {
            resource_id,
            progress: (chunks_done / (chunk_count.max(1) as f64)).min(1.0),
            chunk_index,
            chunk_count: Some(chunk_count),
            chunk_progress: Some(chunk_progress),
        });
    }

    pub(super) fn on_chunk_delivered(self: &Arc<Self>, resource_id: &str, index: u64) {
        let (done, count, finished) = {
            let mut st = self.lock();
            let Some(send) = st.sends.get_mut(resource_id) else {
                return;
            };
            send.to_send.retain(|i| *i != index);
            let done = send.chunk_count.saturating_sub(send.to_send.len() as u64);
            let count = send.chunk_count;
            let finished = send.to_send.is_empty().then(|| DeliveryCheck::of(send));
            if finished.is_some() {
                st.sends.remove(resource_id);
            }
            (done, count, finished)
        };
        self.emit_progress(
            resource_id.to_string(),
            done as f64,
            count,
            Some(index),
            1.0,
        );
        match finished {
            Some(check) => self.confirm_delivery(check),
            None => self.send_next_chunk(resource_id),
        }
    }

    pub(super) fn confirm_delivery(&self, check: DeliveryCheck) {
        let payload = rmpv::Value::Map(vec![
            ("file_id".into(), check.file_id.clone().into()),
            ("chunk_count".into(), check.chunk_count.into()),
        ]);
        let link = check.link;
        let purpose = RequestPurpose::Check(check);
        if let Err(resource_id) =
            self.send_request(link, FILE_CHECK, payload, purpose, FILE_CHECK_TIMEOUT)
        {
            self.emit_failed(resource_id);
        }
    }

    /// Handles the answer to a delivery check, or that there was none.
    pub(super) fn on_check_response(&self, mut check: DeliveryCheck, data: Option<&rmpv::Value>) {
        let flag = |key| data.and_then(|d| map_get_bool(d, key)) == Some(true);
        if flag("complete") {
            self.emit_concluded(check.resource_id, None, true);
            return;
        }
        let now = Instant::now();
        let give_up = if flag("assembling") {
            check.attempt = 1;
            let since = *check.assembling_since.get_or_insert(now);
            now.saturating_duration_since(since) > FILE_ASSEMBLY_TIMEOUT
        } else {
            check.attempt += if data.is_some() {
                1
            } else {
                UNANSWERED_CHECK_WEIGHT
            };
            check.attempt > FILE_CHECK_ATTEMPTS
        };
        let mut st = self.lock();
        if give_up || !st.links.contains_key(&check.link) {
            drop(st);
            log::warn!("the receiver did not confirm that it has the whole file");
            self.emit_failed(check.resource_id);
        } else {
            st.delayed_checks.push((now + FILE_CHECK_INTERVAL, check));
        }
    }

    // --- Receiving ----------------------------------------------------

    pub(super) fn on_request(self: &Arc<Self>, link: LinkKey, request_id: RequestId, plain: &[u8]) {
        let Ok((path_hash, data)) = Link::decode_request(plain) else {
            return;
        };
        if path_hash == Link::path_hash(FILE_CHECK) {
            let response = self.answer_file_check(link, &data);
            self.send_response(link, request_id, response);
        } else if path_hash == Link::path_hash(FILE_OFFER) {
            let core = self.clone();
            // Waits for the user's decision, so it gets a thread of its own.
            thread::spawn(move || {
                let have = core.consider_offer(link, &data);
                core.send_response(link, request_id, offer_response(have.as_deref()));
            });
        }
    }

    fn answer_file_check(&self, link: LinkKey, data: &rmpv::Value) -> rmpv::Value {
        let file_id = map_get_str(data, "file_id").unwrap_or_default();
        let key = (link, file_id);
        let st = self.lock();
        if st.finalizing.contains(&key) {
            return rmpv::Value::Map(vec![
                ("complete".into(), false.into()),
                ("assembling".into(), true.into()),
            ]);
        }
        let complete = st.completed.contains(&key);
        rmpv::Value::Map(vec![("complete".into(), complete.into())])
    }

    fn parse_offer(&self, data: &rmpv::Value) -> Option<Offer> {
        let offer = Offer {
            file_id: map_get_str(data, "file_id")?,
            file_name: map_get_str(data, "file_name")?,
            file_size: map_get_u64(data, "file_size")?,
            chunk_count: map_get_u64(data, "chunk_count")?,
        };
        let valid = offer.file_name.len() <= MAX_OFFER_FILENAME_LEN
            && offer.chunk_count <= offer.file_size.max(1)
            && chunked_transfer::is_valid_offer_ids(&offer.file_id, offer.chunk_count)
            && offer.file_size <= self.config.max_resource_size;
        if !valid {
            return None;
        }
        // Chunks longer than ours would be refused one by one later on.
        if offer.file_size.div_ceil(offer.chunk_count) > self.config.chunk_size {
            log::warn!(
                "rejecting a file offer: its chunks are larger than NETFT_CHUNK_SIZE ({})",
                self.config.chunk_size
            );
            return None;
        }
        Some(offer)
    }

    /// Decides on a `file_offer`. Returns the chunks that are already here if
    /// it was accepted.
    fn consider_offer(self: &Arc<Self>, link: LinkKey, data: &rmpv::Value) -> Option<Vec<u64>> {
        let offer = self.parse_offer(data)?;
        let (decision_tx, decision_rx) = sync_channel(1);
        let (resource_id, link_id, sender_identity) = {
            let mut st = self.lock();
            let resource_id = st.new_id("res");
            let busy = st.finalizing.contains(&(link, offer.file_id.clone()));
            let entry = st.links.get_mut(&link)?;
            if busy || entry.expecting.is_some() || entry.pending_offer.is_some() {
                return None;
            }
            entry.pending_offer = Some(offer.file_id.clone());
            let link_id = entry.id.clone();
            let sender = entry.link.remote_identity.as_ref();
            let sender = sender
                .filter(|_| entry.link.direction == crate::rns::link::LinkDirection::Inbound)
                .map(crate::rns::crypto::PublicIdentity::identity_hash_hex);
            st.decisions.insert(resource_id.clone(), decision_tx);
            (resource_id, link_id, sender)
        };
        self.emit(Event::ResourceIncoming {
            resource_id: resource_id.clone(),
            link_id,
            file_name: Some(offer.file_name.clone()),
            size: offer.file_size,
            sender_identity,
        });
        // No decision in time means no.
        let accepted = decision_rx
            .recv_timeout(self.config.accept_timeout)
            .unwrap_or(false);
        self.lock().decisions.remove(&resource_id);
        let result = accepted
            .then(|| self.accept_offer(link, resource_id, offer))
            .flatten();
        if let Some(entry) = self.lock().links.get_mut(&link) {
            entry.pending_offer = None;
        }
        result
    }

    pub(super) fn decide_resource(&self, resource_id: &str, accepted: bool) -> Result<()> {
        let decision = self.lock().decisions.remove(resource_id);
        decision
            .and_then(|tx| tx.try_send(accepted).ok())
            .ok_or_else(|| {
                FtError::Protocol(format!(
                    "unknown or already-decided resource_id {resource_id}"
                ))
            })
    }

    fn accept_offer(
        self: &Arc<Self>,
        link: LinkKey,
        resource_id: String,
        offer: Offer,
    ) -> Option<Vec<u64>> {
        let dir = &self.config.receive_dir;
        chunked_transfer::touch_partial(dir, &offer.file_id);
        let resumable = || {
            chunked_transfer::resumable_chunks(
                dir,
                &offer.file_id,
                offer.chunk_count,
                offer.file_size,
            )
        };
        let mut have = resumable();
        if have.len() as u64 == offer.chunk_count {
            match self.finalize_offered(link, &resource_id, &offer) {
                OfferedOutcome::Settled => return Some(have),
                OfferedOutcome::Unusable => have = resumable(),
                OfferedOutcome::Failed => {
                    self.emit_failed(resource_id);
                    return None;
                }
            }
        }
        let bytes_received = have
            .iter()
            .filter_map(|&i| chunked_transfer::chunk_path(dir, &offer.file_id, i).ok())
            .filter_map(|path| std::fs::metadata(path).ok())
            .map(|meta| meta.len())
            .sum();
        let expecting = ExpectingTransfer {
            file_id: offer.file_id,
            file_name: offer.file_name,
            file_size: offer.file_size,
            chunk_count: offer.chunk_count,
            resource_id,
            received: have.iter().copied().collect(),
            bytes_received,
            last_activity: Instant::now(),
        };
        let mut st = self.lock();
        if let Some(entry) = st.links.get_mut(&link) {
            entry.expecting = Some(expecting);
            return Some(have);
        }
        drop(st);
        self.emit_failed(expecting.resource_id);
        None
    }

    /// Assembles a file whose chunks are all here already.
    fn finalize_offered(
        self: &Arc<Self>,
        link: LinkKey,
        resource_id: &str,
        offer: &Offer,
    ) -> OfferedOutcome {
        let (tx, rx) = sync_channel(0);
        let core = self.clone();
        let id = resource_id.to_string();
        let offer = Offer {
            file_id: offer.file_id.clone(),
            file_name: offer.file_name.clone(),
            ..*offer
        };
        self.lock().finalizing.insert((link, offer.file_id.clone()));
        thread::spawn(move || {
            let result = core.finalize(link, &offer);
            // If nobody waits any more, the offer was already answered.
            if let Err(unclaimed) = tx.send(result) {
                let path = unclaimed.0.ok().flatten();
                let complete = path.is_some();
                core.emit_concluded(id, path, complete);
            }
        });
        match rx.recv_timeout(OFFER_FINALIZE_WAIT) {
            Ok(Ok(Some(path))) => {
                self.emit_concluded(resource_id.to_string(), Some(path), true);
                OfferedOutcome::Settled
            }
            Ok(Ok(None) | Err(FinalizeError::Reassembly(_))) => OfferedOutcome::Unusable,
            Ok(Err(FinalizeError::Io(e))) => {
                log::error!("could not assemble a received file: {e}");
                OfferedOutcome::Failed
            }
            Err(_) => OfferedOutcome::Settled,
        }
    }

    /// Assembles a received file. The caller must have marked it as finalizing.
    fn finalize(
        &self,
        link: LinkKey,
        offer: &Offer,
    ) -> std::result::Result<Option<String>, FinalizeError> {
        let result = chunked_transfer::try_finalize(
            &self.config.receive_dir,
            &offer.file_id,
            offer.chunk_count,
            &offer.file_name,
            Some(offer.file_size),
        );
        let mut st = self.lock();
        if matches!(result, Ok(Some(_))) {
            st.record_completed(link, offer.file_id.clone());
        }
        st.finalizing.remove(&(link, offer.file_id.clone()));
        result.map(|path| path.map(|p| p.to_string_lossy().into_owned()))
    }

    /// Writes a received chunk to disk. On failure the whole transfer fails.
    pub(super) fn store_chunk(
        &self,
        link: LinkKey,
        resource: &CompletedResource,
    ) -> Option<StoredChunk> {
        let stored = self.try_store_chunk(link, resource);
        if stored.is_none() {
            self.fail_expecting(&link);
        }
        stored
    }

    fn try_store_chunk(&self, link: LinkKey, resource: &CompletedResource) -> Option<StoredChunk> {
        let meta = resource.metadata.as_ref();
        let Some(index) = meta.and_then(|m| map_get_u64(m, "chunk_index")) else {
            log::warn!("received a chunk without its index");
            return None;
        };
        let file_id = meta.and_then(|m| map_get_str(m, "file_id"));
        let len = resource.data.len() as u64;
        let file_id = {
            let st = self.lock();
            let expecting = st.links.get(&link)?.expecting.as_ref()?;
            let wrong_file = file_id.is_some_and(|id| id != expecting.file_id);
            if wrong_file
                || index >= expecting.chunk_count
                || expecting.received.contains(&index)
                || len > self.config.chunk_size
            {
                log::warn!("received a chunk that does not belong to the offered file");
                return None;
            }
            if expecting.bytes_received.saturating_add(len) > expecting.file_size {
                // The chunks staged earlier can be of another size without it
                // showing in the offer. Kept, they would fail every new attempt.
                log::warn!("received a chunk that does not fit the ones already here");
                chunked_transfer::discard_staging(&self.config.receive_dir, &expecting.file_id);
                return None;
            }
            expecting.file_id.clone()
        };
        if let Err(e) =
            chunked_transfer::write_chunk(&self.config.receive_dir, &file_id, index, &resource.data)
        {
            log::error!("could not store a received chunk: {e}");
            return None;
        }

        let mut st = self.lock();
        let st = &mut *st;
        let slot = &mut st.links.get_mut(&link)?.expecting;
        let expecting = slot.as_mut().filter(|e| e.file_id == file_id)?;
        expecting.received.insert(index);
        expecting.bytes_received += len;
        expecting.last_activity = Instant::now();
        let mut stored = StoredChunk {
            resource_id: expecting.resource_id.clone(),
            index,
            received: expecting.received.len() as u64,
            chunk_count: expecting.chunk_count,
            finished: None,
        };
        if stored.received >= stored.chunk_count
            && let Some(done) = slot.take()
        {
            // Marked in the same step, so a `file_check` never finds neither.
            st.finalizing.insert((link, done.file_id.clone()));
            stored.finished = Some(Offer {
                file_id: done.file_id,
                file_name: done.file_name,
                file_size: done.file_size,
                chunk_count: done.chunk_count,
            });
        }
        Some(stored)
    }

    pub(super) fn on_chunk_stored(self: &Arc<Self>, link: LinkKey, stored: StoredChunk) {
        self.emit_progress(
            stored.resource_id.clone(),
            stored.received as f64,
            stored.chunk_count,
            Some(stored.index),
            1.0,
        );
        let Some(offer) = stored.finished else {
            return;
        };
        let core = self.clone();
        // Reassembling a large file must not hold up packet handling.
        thread::spawn(move || {
            let path = core.finalize(link, &offer).unwrap_or_else(|e| {
                log::error!("could not assemble a received file: {e:?}");
                None
            });
            let complete = path.is_some();
            core.emit_concluded(stored.resource_id, path, complete);
        });
    }

    pub(super) fn emit_receive_progress(&self, link: &LinkKey, fraction: f64) {
        let current = {
            let st = self.lock();
            st.links
                .get(link)
                .and_then(|entry| entry.expecting.as_ref())
                .map(|e| (e.resource_id.clone(), e.received.len(), e.chunk_count))
        };
        if let Some((resource_id, done, count)) = current {
            // Which chunk it is only becomes known with its metadata.
            self.emit_progress(resource_id, done as f64 + fraction, count, None, fraction);
        }
    }

    pub(super) fn fail_expecting(&self, link: &LinkKey) {
        let failed = self
            .lock()
            .links
            .get_mut(link)
            .and_then(|entry| entry.expecting.take());
        if let Some(expecting) = failed {
            self.emit_failed(expecting.resource_id);
        }
    }

    /// Gives up on incoming files whose sender stopped sending, so the link
    /// becomes available for another offer.
    pub(super) fn expire_transfers(&self, now: Instant) {
        let idle: Vec<LinkKey> = {
            let st = self.lock();
            st.links
                .iter()
                .filter(|(_, entry)| {
                    entry.incoming.is_empty()
                        && entry.expecting.as_ref().is_some_and(|e| {
                            now.saturating_duration_since(e.last_activity) > TRANSFER_IDLE_TIMEOUT
                        })
                })
                .map(|(key, _)| *key)
                .collect()
        };
        for link in idle {
            self.fail_expecting(&link);
        }
    }
}

/// What became of an offered file whose chunks were all here already.
enum OfferedOutcome {
    /// It was delivered, or is still being assembled.
    Settled,
    /// The chunks were not usable after all and have to be sent again.
    Unusable,
    /// It could not be saved.
    Failed,
}

impl DeliveryCheck {
    fn of(send: &ChunkedSend) -> Self {
        Self {
            resource_id: send.resource_id.clone(),
            link: send.link,
            file_id: send.file_id.clone(),
            chunk_count: send.chunk_count,
            attempt: 1,
            assembling_since: None,
        }
    }
}

/// Builds the answer to an offer, `have` being `None` if it was rejected.
fn offer_response(have: Option<&[u64]>) -> rmpv::Value {
    let mut fields = vec![("accept".into(), have.is_some().into())];
    if let Some(have) = have {
        let list = have.iter().copied().map(rmpv::Value::from).collect();
        fields.push(("have_chunks".into(), rmpv::Value::Array(list)));
    }
    rmpv::Value::Map(fields)
}

fn map_get<'a>(val: &'a rmpv::Value, key: &str) -> Option<&'a rmpv::Value> {
    let entries = val.as_map()?;
    for (k, v) in entries {
        if k.as_str() == Some(key) {
            return Some(v);
        }
    }
    None
}

fn map_get_str(val: &rmpv::Value, key: &str) -> Option<String> {
    map_get(val, key)?.as_str().map(str::to_string)
}

fn map_get_u64(val: &rmpv::Value, key: &str) -> Option<u64> {
    let v = map_get(val, key)?;
    if v.is_bool() {
        return None;
    }
    v.as_u64()
}

fn map_get_bool(val: &rmpv::Value, key: &str) -> Option<bool> {
    map_get(val, key)?.as_bool()
}

fn map_get_u64_vec(val: &rmpv::Value, key: &str) -> Option<Vec<u64>> {
    let arr = map_get(val, key)?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.is_bool() {
            return None;
        }
        out.push(item.as_u64()?);
    }
    Some(out)
}
