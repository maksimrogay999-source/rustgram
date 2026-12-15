//! Telegram TCP packet framing.
//!
//! Provides the abridged transport (`0xef`, word-count headers) and intermediate
//! transport (`0xeeeeeeee`, byte-count headers). The codecs operate on packet
//! bodies; socket buffering and obfuscated2 are layered above them.

use thiserror::Error;

pub const ABRIDGED_MARKER: u8 = 0xef;
pub const INTERMEDIATE_MARKER: u32 = 0xeeee_eeee;
pub const PADDED_INTERMEDIATE_MARKER: u32 = 0xdddd_dddd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMode {
    Abridged,
    Intermediate,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("packet length {0} is not divisible by four")]
    UnalignedPacket(usize),
    #[error("packet is too large: {0} bytes")]
    PacketTooLarge(usize),
    #[error("invalid abridged header")]
    InvalidAbridgedHeader,
    #[error("unexpected intermediate marker 0x{0:08x}")]
    InvalidMarker(u32),
    #[error("frame is truncated: header says {expected} bytes, only {available} are available")]
    Truncated { expected: usize, available: usize },
    #[error("frame has zero length")]
    EmptyFrame,
}

/// Encodes one outgoing packet. The intermediate marker is written separately,
/// once when a connection starts; each returned frame contains only a length
/// prefix and the packet itself.
pub fn encode(mode: TcpMode, packet: &[u8]) -> Result<Vec<u8>, TransportError> {
    if packet.is_empty() { return Err(TransportError::EmptyFrame); }
    if packet.len() % 4 != 0 { return Err(TransportError::UnalignedPacket(packet.len())); }
    match mode {
        TcpMode::Abridged => encode_abridged(packet),
        TcpMode::Intermediate => encode_intermediate(packet),
    }
}

pub fn connection_marker(mode: TcpMode) -> Option<[u8; 4]> {
    match mode {
        TcpMode::Abridged => None,
        TcpMode::Intermediate => Some(INTERMEDIATE_MARKER.to_le_bytes()),
    }
}

fn encode_abridged(packet: &[u8]) -> Result<Vec<u8>, TransportError> {
    let words = packet.len() / 4;
    if words < 0x7f {
        let mut out = Vec::with_capacity(1 + packet.len());
        out.push(words as u8);
        out.extend_from_slice(packet);
        Ok(out)
    } else if words < (1 << 24) {
        let mut out = Vec::with_capacity(4 + packet.len());
        out.push(0x7f);
        out.extend_from_slice(&(words as u32).to_le_bytes()[..3]);
        out.extend_from_slice(packet);
        Ok(out)
    } else {
        Err(TransportError::PacketTooLarge(packet.len()))
    }
}

fn encode_intermediate(packet: &[u8]) -> Result<Vec<u8>, TransportError> {
    if packet.len() >= (1 << 31) { return Err(TransportError::PacketTooLarge(packet.len())); }
    let mut out = Vec::with_capacity(4 + packet.len());
    out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    out.extend_from_slice(packet);
    Ok(out)
}

/// Reads one complete frame from the front of `input`, returning the packet and
/// the number of consumed bytes. `Ok(None)` means more stream bytes are needed.
/// The intermediate marker is connection setup data, so this decoder consumes
/// data frames only.
pub fn decode(mode: TcpMode, input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, TransportError> {
    match mode {
        TcpMode::Abridged => decode_abridged(input),
        TcpMode::Intermediate => decode_intermediate(input),
    }
}

fn decode_abridged(input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, TransportError> {
    let Some(&first) = input.first() else { return Ok(None) };
    let (words, header_len) = if first == 0x7f {
        if input.len() < 4 { return Ok(None); }
        let words = u32::from_le_bytes([input[1], input[2], input[3], 0]) as usize;
        if words < 0x7f { return Err(TransportError::InvalidAbridgedHeader); }
        (words, 4usize)
    } else if first < 0x7f {
        (first as usize, 1usize)
    } else {
        return Err(TransportError::InvalidAbridgedHeader);
    };
    if words == 0 { return Err(TransportError::EmptyFrame); }
    let len = words.checked_mul(4).ok_or(TransportError::PacketTooLarge(usize::MAX))?;
    let total = header_len.checked_add(len).ok_or(TransportError::PacketTooLarge(usize::MAX))?;
    if input.len() < total { return Ok(None); }
    Ok(Some((input[header_len..total].to_vec(), total)))
}

fn decode_intermediate(input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, TransportError> {
    if input.len() < 4 { return Ok(None); }
    let len = u32::from_le_bytes(input[..4].try_into().unwrap());
    if len & 0x8000_0000 != 0 {
        // Quick-ack frames are not data packets; return the marker error until
        // the connection layer exposes a dedicated quick-ack event.
        return Err(TransportError::InvalidMarker(len));
    }
    let len = len as usize;
    if len == 0 { return Err(TransportError::EmptyFrame); }
    if len % 4 != 0 { return Err(TransportError::UnalignedPacket(len)); }
    let total = 4usize.checked_add(len).ok_or(TransportError::PacketTooLarge(usize::MAX))?;
    if input.len() < total { return Ok(None); }
    Ok(Some((input[4..total].to_vec(), total)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abridged_small_packet() {
        let packet = [1, 2, 3, 4, 5, 6, 7, 8];
        let frame = encode(TcpMode::Abridged, &packet).unwrap();
        assert_eq!(frame[0], 2); // two 32-bit words
        assert_eq!(decode(TcpMode::Abridged, &frame).unwrap().unwrap(), (packet.to_vec(), frame.len()));
    }

    #[test]
    fn abridged_extended_length() {
        let packet = vec![0x42; 127 * 4];
        let frame = encode(TcpMode::Abridged, &packet).unwrap();
        assert_eq!(&frame[..4], &[0x7f, 0x7f, 0, 0]);
        assert_eq!(decode(TcpMode::Abridged, &frame).unwrap().unwrap().0, packet);
    }

    #[test]
    fn intermediate_has_connection_marker_and_frame_length() {
        let packet = [0u8; 12];
        assert_eq!(connection_marker(TcpMode::Intermediate), Some([0xee; 4]));
        let frame = encode(TcpMode::Intermediate, &packet).unwrap();
        assert_eq!(&frame[..4], &12u32.to_le_bytes());
        assert_eq!(decode(TcpMode::Intermediate, &frame).unwrap().unwrap().0, packet);
    }

    #[test]
    fn partial_stream_returns_none() {
        let frame = encode(TcpMode::Abridged, &[0u8; 16]).unwrap();
        for end in 0..frame.len() {
            assert_eq!(decode(TcpMode::Abridged, &frame[..end]).unwrap(), None);
        }
        assert!(decode(TcpMode::Abridged, &frame).unwrap().is_some());
    }

    #[test]
    fn can_decode_concatenated_frames_with_consumed_length() {
        let first = encode(TcpMode::Abridged, &[1; 8]).unwrap();
        let second = encode(TcpMode::Abridged, &[2; 12]).unwrap();
        let mut stream = first.clone();
        stream.extend_from_slice(&second);
        let (packet, consumed) = decode(TcpMode::Abridged, &stream).unwrap().unwrap();
        assert_eq!(packet, vec![1; 8]);
        assert_eq!(&stream[consumed..], second);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(encode(TcpMode::Abridged, &[1, 2, 3]), Err(TransportError::UnalignedPacket(3)));
        assert_eq!(decode(TcpMode::Abridged, &[0]), Err(TransportError::EmptyFrame));
        assert_eq!(decode(TcpMode::Abridged, &[0x80]), Err(TransportError::InvalidAbridgedHeader));
        assert_eq!(decode(TcpMode::Intermediate, &[3, 0, 0, 0]), Err(TransportError::UnalignedPacket(3)));
    }
}
