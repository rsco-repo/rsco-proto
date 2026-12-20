use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::codec::{BinDec, BinEnc, BinVal, ProtoError};

pub const WIRE_MAGIC: [u8; 4] = [0x52, 0x42, 0x31, 0x01]; // "RB1\x01"
pub const WIRE_HEADER_LEN: usize = 24;
pub const FLAG_AES_GCM: u16 = 0x0001;
pub const FLAG_CHACHA: u16 = 0x0002;
pub const FLAG_PADDED: u16 = 0x0004;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHeader {
    pub flags: u16,
    pub opcode: u16,
    pub epoch: u32,
    pub nonce: [u8; 12],
}

impl WireHeader {
    pub fn to_bytes(&self) -> [u8; WIRE_HEADER_LEN] {
        let mut h = [0u8; WIRE_HEADER_LEN];
        h[0..4].copy_from_slice(&WIRE_MAGIC);
        h[4..6].copy_from_slice(&self.flags.to_le_bytes());
        h[6..8].copy_from_slice(&self.opcode.to_le_bytes());
        h[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        h[12..24].copy_from_slice(&self.nonce);
        h
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() < WIRE_HEADER_LEN {
            return Err(ProtoError::BadHeader);
        }
        if bytes[0..4] != WIRE_MAGIC {
            return Err(ProtoError::BadHeader);
        }
        let flags = u16::from_le_bytes([bytes[4], bytes[5]]);
        let opcode = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[12..24]);
        Ok(Self { flags, opcode, epoch, nonce })
    }
}

pub fn derive_wire_key(shared_secret: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, ProtoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm).map_err(|_| ProtoError::CryptoFailed)?;
    Ok(okm)
}

fn pack_inner(seq: u64, ts: i64, val: &BinVal, pad_seed: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut enc = BinEnc::with_capacity(128);
    enc.write_varint(seq);
    enc.write_i64(ts);
    enc.write_val(val)?;
    let mut raw = enc.into_bytes();
    // Anti-traffic-analysis jitter padding (1..31 random-looking bytes + 1 byte length trailer)
    let pad_len = ((pad_seed.first().copied().unwrap_or(7) as usize) % 29) + 1;
    for i in 0..pad_len {
        raw.push(pad_seed[i % pad_seed.len()] ^ ((i as u8).wrapping_mul(17)));
    }
    raw.push(pad_len as u8);
    Ok(raw)
}

fn unpack_inner(padded: &[u8], is_padded: bool) -> Result<(u64, i64, BinVal), ProtoError> {
    let slice = if is_padded {
        if padded.is_empty() {
            return Err(ProtoError::CryptoFailed);
        }
        let pad_len = padded[padded.len() - 1] as usize;
        if pad_len == 0 || pad_len + 1 > padded.len() {
            return Err(ProtoError::CryptoFailed);
        }
        &padded[..padded.len() - 1 - pad_len]
    } else {
        padded
    };
    let mut dec = BinDec::new(slice);
    let seq = dec.read_varint()?;
    let ts = dec.read_i64()?;
    let val = dec.read_val()?;
    Ok((seq, ts, val))
}

/// Seal a binary value into an RBIN1 AES-256-GCM frame (compatible with browser WebCrypto SubtleCrypto).
pub fn seal_wire_aes_gcm(
    key: &[u8; 32],
    opcode: u16,
    epoch: u32,
    nonce: [u8; 12],
    seq: u64,
    ts: i64,
    val: &BinVal,
) -> Result<Vec<u8>, ProtoError> {
    let header = WireHeader {
        flags: FLAG_AES_GCM | FLAG_PADDED,
        opcode,
        epoch,
        nonce,
    };
    let aad = header.to_bytes();
    let plain = pack_inner(seq, ts, val, &nonce)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtoError::CryptoFailed)?;
    let ct = cipher
        .encrypt(
            AesNonce::from_slice(&nonce),
            Payload { msg: &plain, aad: &aad },
        )
        .map_err(|_| ProtoError::CryptoFailed)?;
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + ct.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_wire_aes_gcm(
    key: &[u8; 32],
    frame: &[u8],
) -> Result<(WireHeader, u64, i64, BinVal), ProtoError> {
    let header = WireHeader::parse(frame)?;
    if (header.flags & FLAG_AES_GCM) == 0 {
        return Err(ProtoError::BadHeader);
    }
    let aad = &frame[..WIRE_HEADER_LEN];
    let ct = &frame[WIRE_HEADER_LEN..];
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtoError::CryptoFailed)?;
    let plain = cipher
        .decrypt(
            AesNonce::from_slice(&header.nonce),
            Payload { msg: ct, aad },
        )
        .map_err(|_| ProtoError::CryptoFailed)?;
    let (seq, ts, val) = unpack_inner(&plain, (header.flags & FLAG_PADDED) != 0)?;
    Ok((header, seq, ts, val))
}

/// Seal a binary value into an RBIN1 ChaCha20-Poly1305 frame.
pub fn seal_wire_chacha(
    key: &[u8; 32],
    opcode: u16,
    epoch: u32,
    nonce: [u8; 12],
    seq: u64,
    ts: i64,
    val: &BinVal,
) -> Result<Vec<u8>, ProtoError> {
    let header = WireHeader {
        flags: FLAG_CHACHA | FLAG_PADDED,
        opcode,
        epoch,
        nonce,
    };
    let aad = header.to_bytes();
    let plain = pack_inner(seq, ts, val, &nonce)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| ProtoError::CryptoFailed)?;
    let ct = cipher
        .encrypt(
            ChaChaNonce::from_slice(&nonce),
            Payload { msg: &plain, aad: &aad },
        )
        .map_err(|_| ProtoError::CryptoFailed)?;
    let mut out = Vec::with_capacity(WIRE_HEADER_LEN + ct.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_wire_chacha(
    key: &[u8; 32],
    frame: &[u8],
) -> Result<(WireHeader, u64, i64, BinVal), ProtoError> {
    let header = WireHeader::parse(frame)?;
    if (header.flags & FLAG_CHACHA) == 0 {
        return Err(ProtoError::BadHeader);
    }
    let aad = &frame[..WIRE_HEADER_LEN];
    let ct = &frame[WIRE_HEADER_LEN..];
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| ProtoError::CryptoFailed)?;
    let plain = cipher
        .decrypt(
            ChaChaNonce::from_slice(&header.nonce),
            Payload { msg: ct, aad },
        )
        .map_err(|_| ProtoError::CryptoFailed)?;
    let (seq, ts, val) = unpack_inner(&plain, (header.flags & FLAG_PADDED) != 0)?;
    Ok((header, seq, ts, val))
}

/// Seal arbitrary server-side token or secret configuration with ChaCha20-Poly1305 + domain-separated AAD.
pub fn seal_blob(master_key: &[u8; 32], context: &[u8], nonce: [u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let subkey = derive_wire_key(master_key, b"rsco-blob-v1", context)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*subkey).map_err(|_| ProtoError::CryptoFailed)?;
    let ct = cipher
        .encrypt(ChaChaNonce::from_slice(&nonce), Payload { msg: plaintext, aad: context })
        .map_err(|_| ProtoError::CryptoFailed)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_sealed_blob(master_key: &[u8; 32], context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if sealed.len() < 12 + 16 {
        return Err(ProtoError::CryptoFailed);
    }
    let subkey = derive_wire_key(master_key, b"rsco-blob-v1", context)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*subkey).map_err(|_| ProtoError::CryptoFailed)?;
    cipher
        .decrypt(
            ChaChaNonce::from_slice(&sealed[..12]),
            Payload { msg: &sealed[12..], aad: context },
        )
        .map_err(|_| ProtoError::CryptoFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn roundtrip_aes_gcm_wire_frame() {
        let key = *derive_wire_key(b"ephemeral-shared-secret", b"salt-1", b"rsco-wire").unwrap();
        let mut m = BTreeMap::new();
        m.insert("email".into(), BinVal::Str("dropmail.amit@gmail.com".into()));
        m.insert("score".into(), BinVal::Int(99));
        m.insert("ok".into(), BinVal::Bool(true));
        let payload = BinVal::Map(m);
        let nonce = [7u8; 12];
        let frame = seal_wire_aes_gcm(&key, 0x0103, 42, nonce, 9, 1700000000, &payload).unwrap();
        assert_eq!(&frame[0..4], &WIRE_MAGIC);
        // Must never leak plaintext email anywhere in wire frame!
        assert!(!frame.windows(5).any(|w| w == b"amit@"));
        let (hdr, seq, ts, decoded) = open_wire_aes_gcm(&key, &frame).unwrap();
        assert_eq!(hdr.opcode, 0x0103);
        assert_eq!(hdr.epoch, 42);
        assert_eq!(seq, 9);
        assert_eq!(ts, 1700000000);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn roundtrip_chacha_and_blob_tamper_rejected() {
        let key = [0x42u8; 32];
        let nonce = [1u8; 12];
        let val = BinVal::Arr(vec![BinVal::Str("alpha".into()), BinVal::Int(-12345)]);
        let mut frame = seal_wire_chacha(&key, 0x0704, 1, nonce, 1, 100, &val).unwrap();
        let (_, _, _, dec) = open_wire_chacha(&key, &frame).unwrap();
        assert_eq!(dec, val);
        // Flip bit in AAD opcode -> must fail AEAD authentication
        frame[6] ^= 0x01;
        assert!(open_wire_chacha(&key, &frame).is_err());

        let sealed = seal_blob(&key, b"session-ctx", nonce, b"secret-token").unwrap();
        assert_eq!(open_sealed_blob(&key, b"session-ctx", &sealed).unwrap(), b"secret-token");
        assert!(open_sealed_blob(&key, b"wrong-ctx", &sealed).is_err());
    }
}
