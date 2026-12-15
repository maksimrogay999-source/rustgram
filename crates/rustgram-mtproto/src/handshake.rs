//! First two steps of Telegram's auth-key handshake, backed by the constructor
//! IDs and field layouts in `schema/mtproto_api.tl` and TDLib's Handshake.cpp.

use rustgram_crypto::pq;
use rustgram_crypto::rsa::{production_key, RsaError, RsaKey};
use rustgram_crypto::random_bytes;
use rustgram_tl::{Decoder, Encoder, TlError, VECTOR_CONSTRUCTOR};
use thiserror::Error;

pub const REQ_PQ_MULTI: u32 = 0xbe7e_8ef1;
pub const RES_PQ: u32 = 0x0516_2463;
pub const REQ_DH_PARAMS: u32 = 0xd712_e4be;
pub const P_Q_INNER_DATA_DC: u32 = 0xa9f5_5f95;
pub const P_Q_INNER_DATA_TEMP_DC: u32 = 0x56fd_df88;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResPq {
    pub nonce: [u8; 16],
    pub server_nonce: [u8; 16],
    pub pq: Vec<u8>,
    pub fingerprints: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhParamsRequest {
    pub nonce: [u8; 16],
    pub server_nonce: [u8; 16],
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub fingerprint: i64,
    pub encrypted_data: [u8; 256],
    pub new_nonce: [u8; 32],
}

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("TL decode error: {0}")]
    Tl(#[from] TlError),
    #[error("unexpected resPQ constructor 0x{0:08x}")]
    WrongConstructor(u32),
    #[error("client nonce does not match resPQ")]
    NonceMismatch,
    #[error("server did not advertise a supported RSA fingerprint")]
    NoRsaKey,
    #[error("could not factor server pq: {0}")]
    Factor(#[from] pq::FactorError),
    #[error("RSA encryption failed: {0}")]
    Rsa(#[from] RsaError),
    #[error("RSA inner data exceeds Telegram's 144-byte limit ({0} bytes)")]
    InnerDataTooLong(usize),
}

pub fn encode_req_pq_multi(nonce: &[u8; 16]) -> Vec<u8> {
    let mut e = Encoder::with_capacity(20);
    e.write_u32(REQ_PQ_MULTI);
    e.write_int128(nonce);
    e.into_bytes()
}

pub fn decode_res_pq(bytes: &[u8], expected_nonce: &[u8; 16]) -> Result<ResPq, HandshakeError> {
    let mut d = Decoder::new(bytes);
    let constructor = d.read_u32()?;
    if constructor != RES_PQ { return Err(HandshakeError::WrongConstructor(constructor)); }
    let nonce = d.read_int128()?;
    let server_nonce = d.read_int128()?;
    let pq = d.read_bytes()?.to_vec();
    let vector_id = d.read_u32()?;
    if vector_id != VECTOR_CONSTRUCTOR { return Err(HandshakeError::Tl(TlError::InvalidVector(vector_id))); }
    let count = d.read_i32()?;
    if count < 0 { return Err(HandshakeError::Tl(TlError::NegativeVectorLength(count))); }
    if count > 64 { return Err(HandshakeError::Tl(TlError::LengthLimit(count as usize))); }
    let mut fingerprints = Vec::with_capacity(count as usize);
    for _ in 0..count { fingerprints.push(d.read_i64()?); }
    if nonce != *expected_nonce { return Err(HandshakeError::NonceMismatch); }
    Ok(ResPq { nonce, server_nonce, pq, fingerprints })
}

pub fn make_req_dh_params(
    response: &ResPq,
    dc_id: i32,
    expires_in: Option<i32>,
    key: Option<&RsaKey>,
) -> Result<DhParamsRequest, HandshakeError> {
    let key = match key { Some(key) => key, None => production_key() };
    if !response.fingerprints.contains(&key.fingerprint) { return Err(HandshakeError::NoRsaKey); }
    let (p, q) = pq::factorize(&response.pq)?;

    let new_nonce = random_bytes::<32>();
    let mut inner = Encoder::with_capacity(144);
    match expires_in {
        Some(expires) => {
            inner.write_u32(P_Q_INNER_DATA_TEMP_DC);
            inner.write_bytes(&response.pq);
            inner.write_bytes(&p);
            inner.write_bytes(&q);
            inner.write_int128(&response.nonce);
            inner.write_int128(&response.server_nonce);
            inner.write_int256(&new_nonce);
            inner.write_i32(dc_id);
            inner.write_i32(expires);
        }
        None => {
            inner.write_u32(P_Q_INNER_DATA_DC);
            inner.write_bytes(&response.pq);
            inner.write_bytes(&p);
            inner.write_bytes(&q);
            inner.write_int128(&response.nonce);
            inner.write_int128(&response.server_nonce);
            inner.write_int256(&new_nonce);
            inner.write_i32(dc_id);
        }
    }
    if inner.len() > 144 { return Err(HandshakeError::InnerDataTooLong(inner.len())); }
    let encrypted_data = key.encrypt_telegram_padded(inner.as_slice())?;
    Ok(DhParamsRequest { nonce: response.nonce, server_nonce: response.server_nonce, p, q, fingerprint: key.fingerprint, encrypted_data, new_nonce })
}

pub fn encode_req_dh_params(request: &DhParamsRequest) -> Vec<u8> {
    let mut e = Encoder::with_capacity(360);
    e.write_u32(REQ_DH_PARAMS);
    e.write_int128(&request.nonce);
    e.write_int128(&request.server_nonce);
    e.write_bytes(&request.p);
    e.write_bytes(&request.q);
    e.write_i64(request.fingerprint);
    e.write_bytes(&request.encrypted_data);
    e.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_pq_multi_matches_tl_schema() {
        let nonce = [0xabu8; 16];
        let bytes = encode_req_pq_multi(&nonce);
        assert_eq!(&bytes[..4], &REQ_PQ_MULTI.to_le_bytes());
        assert_eq!(&bytes[4..], &nonce);
    }

    #[test]
    fn decodes_res_pq_and_checks_nonce() {
        let nonce = [1u8; 16];
        let server_nonce = [2u8; 16];
        let mut e = Encoder::new();
        e.write_u32(RES_PQ);
        e.write_int128(&nonce);
        e.write_int128(&server_nonce);
        e.write_bytes(&[0x17, 0xed, 0x48, 0x8d, 0x00, 0x00, 0x00, 0x01]);
        e.write_vector(&[production_key().fingerprint], |e, value| e.write_i64(*value));
        let parsed = decode_res_pq(e.as_slice(), &nonce).unwrap();
        assert_eq!(parsed.server_nonce, server_nonce);
        assert_eq!(parsed.fingerprints, vec![production_key().fingerprint]);
        assert_eq!(decode_res_pq(e.as_slice(), &[9u8; 16]).unwrap_err().to_string(), "client nonce does not match resPQ");
    }

    #[test]
    fn makes_req_dh_params_from_real_key_and_pq() {
        let response = ResPq { nonce: [3u8; 16], server_nonce: [4u8; 16], pq: (2_147_483_647u64 * 2_147_483_629u64).to_be_bytes().to_vec(), fingerprints: vec![production_key().fingerprint] };
        let request = make_req_dh_params(&response, 2, None, None).unwrap();
        assert!(request.p < request.q);
        assert_eq!(request.encrypted_data.len(), 256);
        let wire = encode_req_dh_params(&request);
        let mut d = Decoder::new(&wire);
        assert_eq!(d.read_u32().unwrap(), REQ_DH_PARAMS);
        assert_eq!(d.read_int128().unwrap(), response.nonce);
        assert_eq!(d.read_int128().unwrap(), response.server_nonce);
        assert_eq!(d.read_bytes().unwrap(), request.p);
        assert_eq!(d.read_bytes().unwrap(), request.q);
        assert_eq!(d.read_i64().unwrap(), request.fingerprint);
        assert_eq!(d.read_bytes().unwrap(), request.encrypted_data);
        assert!(d.is_finished());
    }

    #[test]
    fn rejects_unadvertised_rsa_key() {
        let response = ResPq { nonce: [0; 16], server_nonce: [1; 16], pq: vec![0x0f, 0x42, 0x43], fingerprints: vec![] };
        assert!(matches!(make_req_dh_params(&response, 2, None, None), Err(HandshakeError::NoRsaKey)));
    }
}
