//! Bounded reassembly of one direction's QUIC Initial `CRYPTO` stream into
//! TLS handshake messages (RFC 9000 §19.6).

use std::collections::BTreeMap;

/// Furthest a frame may reach past the next expected message, and so the
/// longest message that can be read.
const MAX_BUFFERED: usize = 16_384;
/// Most separate pieces kept while waiting for the gaps between them.
const MAX_SEGMENTS: usize = 128;
/// Memory charged for each piece on top of its bytes.
const SEGMENT_OVERHEAD: usize = 64;

/// Collects `CRYPTO` frames in any order and yields complete handshake
/// messages. Holds only bytes that were received, never the gaps.
#[derive(Default)]
pub(crate) struct CryptoStream {
    /// Stream offset where the next message starts.
    base: u64,
    /// Received bytes by offset from `base`; no two pieces touch.
    segments: BTreeMap<usize, Vec<u8>>,
    finished: bool,
}

impl CryptoStream {
    /// Adds one frame. Bytes already received are kept as they are.
    pub(crate) fn push(&mut self, offset: u64, data: &[u8]) {
        if self.finished {
            return;
        }
        let (start, data) = if let Some(ahead) = offset.checked_sub(self.base) {
            (usize::try_from(ahead).unwrap_or(usize::MAX), data)
        } else {
            let read = usize::try_from(self.base - offset).unwrap_or(usize::MAX);
            (0, data.get(read..).unwrap_or_default())
        };
        let room = MAX_BUFFERED.saturating_sub(start);
        let data = data.get(..room).unwrap_or(data);
        if data.is_empty() {
            return;
        }
        let end = start + data.len();

        // Pieces overlapping or touching the new one, the last one first.
        let touching: Vec<usize> = self
            .segments
            .range(..=end)
            .rev()
            .take_while(|(at, piece)| *at + piece.len() >= start)
            .map(|(&at, _)| at)
            .collect();
        if touching.is_empty() && self.segments.len() >= MAX_SEGMENTS {
            return;
        }

        let bytes = |from: usize, to: usize| data.get(from - start..to - start).unwrap_or_default();
        let mut merged_at = start;
        let mut merged = Vec::new();
        let mut filled_to = start;
        for at in touching.into_iter().rev() {
            let piece = self.segments.remove(&at).unwrap_or_default();
            let piece_end = at + piece.len();
            if at <= start {
                merged_at = at;
                merged = piece;
            } else {
                merged.extend_from_slice(bytes(filled_to, at));
                merged.extend_from_slice(&piece);
            }
            filled_to = piece_end;
        }
        if filled_to < end {
            merged.extend_from_slice(bytes(filled_to, end));
        }
        self.segments.insert(merged_at, merged);
    }

    /// Removes and returns the next handshake message, header included, once
    /// all of it has arrived.
    pub(crate) fn take_message(&mut self) -> Option<Vec<u8>> {
        let received = self.segments.get(&0)?;
        let &[_, len_hi, len_mid, len_lo] = received.first_chunk::<4>()?;
        let len = 4 + usize::try_from(u32::from_be_bytes([0, len_hi, len_mid, len_lo])).ok()?;
        if len > MAX_BUFFERED {
            self.finish();
            return None;
        }
        let message = received.get(..len)?.to_vec();

        self.base += len as u64;
        for (at, mut piece) in std::mem::take(&mut self.segments) {
            if at == 0 {
                piece.drain(..len);
                if !piece.is_empty() {
                    self.segments.insert(0, piece);
                }
            } else {
                self.segments.insert(at - len, piece);
            }
        }
        Some(message)
    }

    /// Frees the buffer and ignores further frames until [`Self::resume`].
    pub(crate) fn finish(&mut self) {
        self.finished = true;
        self.segments.clear();
    }

    /// Accepts frames again, for the message after the last one taken.
    pub(crate) fn resume(&mut self) {
        self.finished = false;
    }

    /// Approximate heap memory held.
    pub(crate) fn memory(&self) -> usize {
        self.segments
            .values()
            .map(|piece| piece.capacity() + SEGMENT_OVERHEAD)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(body: &[u8]) -> Vec<u8> {
        let mut out = vec![1, 0, 0, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn joins_pieces_in_any_order_with_overlaps_and_duplicates() {
        let body: Vec<u8> = (0..60).collect();
        let whole = message(&body);
        let pieces = [(40, 64), (10, 20), (10, 20), (30, 45), (0, 12), (15, 35)];
        for rotation in 0..pieces.len() {
            let mut order = pieces;
            order.rotate_left(rotation);
            let mut stream = CryptoStream::default();
            let mut taken = Vec::new();
            for (from, to) in order {
                stream.push(from as u64, whole.get(from..to).unwrap());
                taken.extend(stream.take_message());
            }
            assert_eq!(taken, std::slice::from_ref(&whole), "{order:?}");
            assert_eq!(stream.memory(), 0);
        }
    }

    #[test]
    fn yields_consecutive_messages_and_ignores_retransmitted_ones() {
        let (first, second) = (message(b"one"), message(b"second"));
        let both = [first.clone(), second.clone()].concat();
        let mut stream = CryptoStream::default();
        stream.push(0, both.get(..9).unwrap());
        assert_eq!(stream.take_message(), Some(first.clone()));
        stream.push(0, &first);
        assert_eq!(stream.take_message(), None);
        stream.push(0, &both);
        assert_eq!(stream.take_message(), Some(second));
    }

    #[test]
    fn a_far_offset_or_many_pieces_cost_little_memory() {
        let mut stream = CryptoStream::default();
        stream.push(MAX_BUFFERED as u64 - 1, &[1, 2, 3]);
        stream.push(MAX_BUFFERED as u64, &[1]);
        stream.push(u64::MAX, &[1]);
        assert!(stream.memory() < 100, "{}", stream.memory());
        for offset in (0..MAX_BUFFERED as u64).step_by(2) {
            stream.push(offset, &[1]);
        }
        assert!(stream.memory() <= MAX_SEGMENTS * (SEGMENT_OVERHEAD + 8));
    }

    #[test]
    fn gives_up_on_a_message_too_long_to_buffer() {
        let mut stream = CryptoStream::default();
        stream.push(0, &[1, 0xff, 0xff, 0xff, 0]);
        assert_eq!(stream.take_message(), None);
        assert_eq!(stream.memory(), 0);
    }
}
