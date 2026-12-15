//! MTProto 2.0 packet encryption and validation.
//!
//! The byte layout is taken from tdlib's `td/mtproto/Transport.cpp`: the outer
//! auth_key_id and 16-byte msg_key are cleartext; salt, session_id, message_id,
//! seq_no, body length, body and random padding form the AES-IGE encrypted part.
//! Client-to-server uses x=0; server-to-client uses x=8 in both KDFs.

pub mod handshake;

use rustgram_crypto::{auth_key_id, ige, random_vec, sha256};
use thiserror::Error;

pub const AUTH_KEY_LEN: usize = 256;
pub const MSG_KEY_LEN: usize = 16;
const OUTER_HEADER_LEN: usize = 8 + MSG_KEY_LEN;
const INNER_HEADER_LEN: usize = 8 + 8 + 8 + 4 + 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    fn x(self) -> usize {
        match self { Self::ClientToServer => 0, Self::ServerToClient => 8 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainMessage {
    pub salt: i64,
    pub session_id: i64,
    pub message_id: i64,
    pub seq_no: i32,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PacketError {
    #[error("auth key must be exactly 256 bytes, got {0}")]
    BadAuthKeyLength(usize),
    #[error("packet is too short: {0} bytes")]
    TooShort(usize),
    #[error("auth_key_id does not match the supplied key")]
    AuthKeyIdMismatch,
    #[error("encrypted payload is not block aligned")]
    UnalignedCiphertext,
    #[error("message key does not authenticate the decrypted packet")]
    MessageKeyMismatch,
    #[error("encrypted payload is too short for the MTProto header")]
    ShortInnerHeader,
    #[error("body length {body_len} exceeds available payload {available}")]
    BodyLength { body_len: usize, available: usize },
    #[error("MTProto 2.0 padding length {0} is outside 12..=1024")]
    BadPadding(usize),
    #[error("body length is not divisible by four")]
    BodyNotWordAligned,
    #[error("body is too large")]
    BodyTooLarge,
    #[error("AES-IGE failed: {0}")]
    Ige(#[from] ige::IgeError),
}

/// MTProto 2.0 KDF2 from tdlib's `KDF.cpp`. `x=0` for client-to-server and
/// `x=8` for server-to-client.
pub fn kdf2(auth_key: &[u8; AUTH_KEY_LEN], msg_key: &[u8; MSG_KEY_LEN], x: usize) -> ([u8; 32], [u8; 32]) {
    let mut a = Vec::with_capacity(52);
    a.extend_from_slice(msg_key);
    a.extend_from_slice(&auth_key[x..x + 36]);
    let sha_a = sha256(&a);

    let mut b = Vec::with_capacity(52);
    b.extend_from_slice(&auth_key[40 + x..40 + x + 36]);
    b.extend_from_slice(msg_key);
    let sha_b = sha256(&b);

    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&sha_a[..8]);
    key[8..24].copy_from_slice(&sha_b[8..24]);
    key[24..].copy_from_slice(&sha_a[24..32]);

    let mut iv = [0u8; 32];
    iv[..8].copy_from_slice(&sha_b[..8]);
    iv[8..24].copy_from_slice(&sha_a[8..24]);
    iv[24..].copy_from_slice(&sha_b[24..32]);
    (key, iv)
}

/// Encrypts one MTProto common message. The function uses 12..=1024 bytes of
/// fresh padding so packets cannot reveal their exact body size.
pub fn encrypt_message(
    auth_key: &[u8],
    direction: Direction,
    message: &PlainMessage,
) -> Result<Vec<u8>, PacketError> {
    let key: &[u8; AUTH_KEY_LEN] = auth_key.try_into().map_err(|_| PacketError::BadAuthKeyLength(auth_key.len()))?;
    if message.body.len() > u32::MAX as usize { return Err(PacketError::BodyTooLarge); }
    if message.body.len() % 4 != 0 { return Err(PacketError::BodyNotWordAligned); }

    let mut inner = Vec::with_capacity(INNER_HEADER_LEN + message.body.len() + 32);
    inner.extend_from_slice(&message.salt.to_le_bytes());
    inner.extend_from_slice(&message.session_id.to_le_bytes());
    inner.extend_from_slice(&message.message_id.to_le_bytes());
    inner.extend_from_slice(&message.seq_no.to_le_bytes());
    inner.extend_from_slice(&(message.body.len() as u32).to_le_bytes());
    inner.extend_from_slice(&message.body);

    let minimum = 12usize;
    let mut padding_len = minimum;
    while (inner.len() + padding_len) % 16 != 0 { padding_len += 1; }
    // Keep the standard non-random-padded packet sizing used by tdlib.
    let encrypted_len = inner.len() + padding_len;
    let rounded = [64usize, 128, 192, 256, 384, 512, 768, 1024, 1280]
        .into_iter().find(|&size| encrypted_len <= size)
        .unwrap_or_else(|| ((encrypted_len - 1280 + 447) / 448) * 448 + 1280);
    padding_len = rounded - inner.len();
    if padding_len < 12 || padding_len > 1024 { return Err(PacketError::BadPadding(padding_len)); }
    inner.extend_from_slice(&random_vec(padding_len));

    // msg_key_large = SHA256(auth_key[88+x..120+x] + plaintext); msg_key is
    // digest[8..24], exactly as tdlib's calc_message_key2.
    let x = direction.x();
    let mut hash_input = Vec::with_capacity(32 + inner.len());
    hash_input.extend_from_slice(&key[88 + x..120 + x]);
    hash_input.extend_from_slice(&inner);
    let digest = sha256(&hash_input);
    let mut msg_key = [0u8; MSG_KEY_LEN];
    msg_key.copy_from_slice(&digest[8..24]);

    let (aes_key, aes_iv) = kdf2(key, &msg_key, x);
    ige::encrypt(&aes_key, &aes_iv, &mut inner)?;

    let mut packet = Vec::with_capacity(OUTER_HEADER_LEN + inner.len());
    packet.extend_from_slice(&auth_key_id(key).to_le_bytes());
    packet.extend_from_slice(&msg_key);
    packet.extend_from_slice(&inner);
    Ok(packet)
}

/// Decrypts and authenticates one packet. Server replies use `ServerToClient`;
/// a key mismatch, invalid padding or bad length rejects the packet.
pub fn decrypt_message(
    auth_key: &[u8],
    direction: Direction,
    packet: &[u8],
) -> Result<PlainMessage, PacketError> {
    let key: &[u8; AUTH_KEY_LEN] = auth_key.try_into().map_err(|_| PacketError::BadAuthKeyLength(auth_key.len()))?;
    if packet.len() < OUTER_HEADER_LEN + INNER_HEADER_LEN { return Err(PacketError::TooShort(packet.len())); }
    let packet_auth_id = i64::from_le_bytes(packet[..8].try_into().unwrap());
    if packet_auth_id != auth_key_id(key) { return Err(PacketError::AuthKeyIdMismatch); }

    let mut msg_key = [0u8; MSG_KEY_LEN];
    msg_key.copy_from_slice(&packet[8..24]);
    let encrypted = &packet[OUTER_HEADER_LEN..];
    if encrypted.len() % 16 != 0 { return Err(PacketError::UnalignedCiphertext); }
    let (aes_key, aes_iv) = kdf2(key, &msg_key, direction.x());
    let mut inner = encrypted.to_vec();
    ige::decrypt(&aes_key, &aes_iv, &mut inner)?;

    let x = direction.x();
    let mut hash_input = Vec::with_capacity(32 + inner.len());
    hash_input.extend_from_slice(&key[88 + x..120 + x]);
    hash_input.extend_from_slice(&inner);
    let digest = sha256(&hash_input);
    if digest[8..24] != msg_key { return Err(PacketError::MessageKeyMismatch); }

    let body_len = u32::from_le_bytes(inner[28..32].try_into().unwrap()) as usize;
    let available = inner.len() - INNER_HEADER_LEN;
    if body_len > available { return Err(PacketError::BodyLength { body_len, available }); }
    if body_len % 4 != 0 { return Err(PacketError::BodyNotWordAligned); }
    let padding_len = available - body_len;
    if !(12..=1024).contains(&padding_len) { return Err(PacketError::BadPadding(padding_len)); }

    Ok(PlainMessage {
        salt: i64::from_le_bytes(inner[0..8].try_into().unwrap()),
        session_id: i64::from_le_bytes(inner[8..16].try_into().unwrap()),
        message_id: i64::from_le_bytes(inner[16..24].try_into().unwrap()),
        seq_no: i32::from_le_bytes(inner[24..28].try_into().unwrap()),
        body: inner[INNER_HEADER_LEN..INNER_HEADER_LEN + body_len].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip_both_directions() {
        let auth_key: [u8; AUTH_KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
        let plain = PlainMessage {
            salt: 0x1122_3344_5566_7788,
            session_id: -0x1020_3040_5060_708,
            message_id: 0x7654_3210_1234_5678,
            seq_no: 42,
            body: vec![0x5a; 128],
        };
        for direction in [Direction::ClientToServer, Direction::ServerToClient] {
            let packet = encrypt_message(&auth_key, direction, &plain).unwrap();
            assert_eq!(&packet[..8], &auth_key_id(&auth_key).to_le_bytes());
            let decoded = decrypt_message(&auth_key, direction, &packet).unwrap();
            assert_eq!(decoded, plain);
        }
    }

    #[test]
    fn rejects_wrong_key_and_tampering() {
        let auth_key = [0x33u8; AUTH_KEY_LEN];
        let wrong_key = [0x44u8; AUTH_KEY_LEN];
        let plain = PlainMessage { salt: 1, session_id: 2, message_id: 4, seq_no: 1, body: vec![0; 4] };
        let mut packet = encrypt_message(&auth_key, Direction::ClientToServer, &plain).unwrap();
        assert_eq!(decrypt_message(&wrong_key, Direction::ClientToServer, &packet), Err(PacketError::AuthKeyIdMismatch));
        packet[24] ^= 1;
        assert!(matches!(decrypt_message(&auth_key, Direction::ClientToServer, &packet), Err(PacketError::MessageKeyMismatch)));
    }

    #[test]
    fn rejects_non_word_aligned_body() {
        let auth_key = [0x22u8; AUTH_KEY_LEN];
        let plain = PlainMessage { salt: 0, session_id: 0, message_id: 4, seq_no: 0, body: vec![1, 2, 3] };
        assert_eq!(encrypt_message(&auth_key, Direction::ClientToServer, &plain), Err(PacketError::BodyNotWordAligned));
    }

    #[test]
    fn kdf2_produces_distinct_directions() {
        let key: [u8; AUTH_KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17));
        let msg_key: [u8; MSG_KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(13));
        assert_ne!(kdf2(&key, &msg_key, 0), kdf2(&key, &msg_key, 8));
    }
}
