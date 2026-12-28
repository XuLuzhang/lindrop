// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Wire framing, SoftBus varint/TLV, RSA-2048 identity, AES-GCM control/channel/DFile crypto
//! for Huawei Share LAN interoperability (ported from GPL-3.0 upstream TakeruF/androp).

use aes_gcm::aead::generic_array::typenum::{U12, U16};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::{Aes128, Aes256};
use aes_gcm::{AesGcm, Nonce};
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::RngCore;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_nonce_12() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let c = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    nonce[..8].copy_from_slice(&c.to_be_bytes());
    OsRng.fill_bytes(&mut nonce[8..]);
    nonce
}

fn next_nonce_16() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    let c = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    nonce[..8].copy_from_slice(&c.to_be_bytes());
    OsRng.fill_bytes(&mut nonce[8..]);
    nonce
}

type HmacSha256 = Hmac<Sha256>;
type Aes256Gcm12 = AesGcm<Aes256, U12>;
type Aes256Gcm16 = AesGcm<Aes256, U16>;
type Aes128Gcm12 = AesGcm<Aes128, U12>;

pub const MAGIC: u32 = 0xBABE_FACE;
pub const HEADER_SIZE: usize = 24;
pub const FRAME_LIMIT: usize = 65_536;
pub const PREVIEW_MTU: usize = 64 * 1024 * 1024;
pub const BYTE_CRYPTO_OVERHEAD: usize = 28;
pub const DFILE_AAD: &[u8; 64] = &[b'A'; 64];
pub const DFILE_MAX_PAYLOAD: usize = 14_720;
pub const DFILE_CHUNK_SIZE: usize = 1422;

pub const META_INFO: u32 = 0xFFFF_0002;
pub const META_ACK: u32 = 0xFFFF_0008;
pub const META_ACK_TEXT: &[u8] = b"META_DEVICE_INFO_ACK\0";

#[derive(Clone)]
pub struct Identity {
    pub private_key: RsaPrivateKey,
    pub public_der: Vec<u8>,
    pub device_hash: [u8; 16],
    pub recv_identity: String,
    pub send_identity: String,
    pub node_id: String,
}

impl Identity {
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let private_key = match fs::read_to_string(path) {
            Ok(pem) => RsaPrivateKey::from_pkcs8_pem(&pem).context("parse identity.pem")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut rng = OsRng;
                let key = RsaPrivateKey::new(&mut rng, 2048).context("generate RSA-2048 identity")?;
                let pem = key.to_pkcs8_pem(LineEnding::LF).context("encode identity PEM")?;
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                let mut rnd = [0u8; 4];
                OsRng.fill_bytes(&mut rnd);
                let tmp = path.with_extension(format!("pem.tmp.{}", hex::encode(rnd)));
                {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&tmp)?;
                    file.write_all(pem.as_bytes())?;
                    file.sync_all()?;
                }
                if fs::hard_link(&tmp, path).is_err() {
                    let _ = fs::remove_file(&tmp);
                    let existing = fs::read_to_string(path)?;
                    RsaPrivateKey::from_pkcs8_pem(&existing)?
                } else {
                    let _ = fs::remove_file(&tmp);
                    key
                }
            }
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        Self::from_private_key(private_key)
    }

    pub fn from_private_key(private_key: RsaPrivateKey) -> Result<Self> {
        let public_der = private_key
            .to_public_key()
            .to_public_key_der()
            .context("encode SPKI DER")?
            .as_bytes()
            .to_vec();
        let digest = key_hash(&public_der);
        let hex8 = hex::encode_upper(&digest[..8]);
        let mut device_hash = [0u8; 16];
        device_hash.copy_from_slice(hex8.as_bytes());
        let recv_identity = hex::encode_upper(&digest[..6]);
        let w0 = u16::from_le_bytes([digest[0], digest[1]]);
        let w1 = u16::from_le_bytes([digest[2], digest[3]]);
        let w2 = u16::from_le_bytes([digest[4], digest[5]]);
        let send_identity = format!("{w0:04X}{w1:04X}{w2:04X}");
        let node_id = meta_node_id(&public_der);
        Ok(Self {
            private_key,
            public_der,
            device_hash,
            recv_identity,
            send_identity,
            node_id,
        })
    }
}

pub fn key_hash(public_der: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&public_der[..16]).expect("HMAC accepts any key");
    mac.update(public_der);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

pub fn meta_node_id(public_der: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&public_der[..16]).expect("HMAC accepts any key");
    mac.update(b"LinDrop META_NODE_ID\0");
    mac.update(public_der);
    hex::encode_upper(mac.finalize().into_bytes())
}

pub fn peer_trust_fingerprint(peer_public_der: &[u8]) -> String {
    let digest = Sha256::digest(peer_public_der);
    format!("huawei-key:{}", hex::encode(digest))
}

/// Seven-bit groups where MSB=1 marks the final byte (opposite of protobuf).
pub fn encode_varint(mut value: usize) -> Result<Vec<u8>> {
    if value >= (1 << 28) {
        bail!("varint outside supported range");
    }
    let mut out = Vec::with_capacity(4);
    while value >= 128 {
        out.push((value & 127) as u8);
        value >>= 7;
    }
    out.push((value as u8) | 128);
    Ok(out)
}

pub fn read_varint(data: &[u8], mut offset: usize) -> Result<(usize, usize)> {
    let mut value = 0usize;
    for shift in (0..28).step_by(7) {
        if offset >= data.len() {
            bail!("truncated varint");
        }
        let byte = data[offset];
        offset += 1;
        value |= ((byte & 127) as usize) << shift;
        if (byte & 128) != 0 {
            return Ok((value, offset));
        }
    }
    bail!("oversized varint")
}

pub fn encode_tlv(tag: usize, value: &[u8]) -> Vec<u8> {
    let mut out = encode_varint(tag).expect("tag varint");
    out.extend_from_slice(&encode_varint(value.len()).expect("len varint"));
    out.extend_from_slice(value);
    out
}

pub fn unwrap_tlv(data: &[u8], expected_tag: usize) -> Result<&[u8]> {
    let (tag, off) = read_varint(data, 0)?;
    let (size, off) = read_varint(data, off)?;
    if tag != expected_tag || off + size != data.len() {
        bail!("unexpected TLV (got tag {tag}, expected {expected_tag})");
    }
    Ok(&data[off..])
}

pub fn decode_tlvs(data: &[u8]) -> Result<Vec<(usize, &[u8])>> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if items.len() >= 32 {
            bail!("too many TLV fields");
        }
        let (tag, off) = read_varint(data, offset)?;
        let (size, off) = read_varint(data, off)?;
        if size > data.len() - off {
            bail!("truncated TLV field");
        }
        items.push((tag, &data[off..off + size]));
        offset = off + size;
    }
    Ok(items)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u32,
    pub module: u32,
    pub sequence: u64,
    pub flags: u32,
    pub length: u32,
}

impl FrameHeader {
    pub fn pack(self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.module.to_le_bytes());
        buf[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        buf[16..20].copy_from_slice(&self.flags.to_le_bytes());
        buf[20..24].copy_from_slice(&self.length.to_le_bytes());
        buf
    }

    pub fn unpack(buf: &[u8]) -> Result<Self> {
        if buf.len() < HEADER_SIZE {
            bail!("short frame header");
        }
        Ok(Self {
            magic: u32::from_le_bytes(buf[0..4].try_into()?),
            module: u32::from_le_bytes(buf[4..8].try_into()?),
            sequence: u64::from_le_bytes(buf[8..16].try_into()?),
            flags: u32::from_le_bytes(buf[16..20].try_into()?),
            length: u32::from_le_bytes(buf[20..24].try_into()?),
        })
    }
}

pub fn pack_frame(module: u32, sequence: u64, flags: u32, payload: &[u8]) -> Vec<u8> {
    let hdr = FrameHeader {
        magic: MAGIC,
        module,
        sequence,
        flags,
        length: payload.len() as u32,
    };
    let mut out = Vec::with_capacity(HEADER_SIZE + payload.len());
    out.extend_from_slice(&hdr.pack());
    out.extend_from_slice(payload);
    out
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, timeout: Duration) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let mut header_buf = [0u8; HEADER_SIZE];
        reader.read_exact(&mut header_buf).await?;
        let hdr = FrameHeader::unpack(&header_buf)?;
        if hdr.magic != MAGIC || (hdr.length as usize) > FRAME_LIMIT {
            bail!("invalid frame header (magic={:#x}, len={})", hdr.magic, hdr.length);
        }
        let mut full = vec![0u8; HEADER_SIZE + hdr.length as usize];
        full[..HEADER_SIZE].copy_from_slice(&header_buf);
        reader.read_exact(&mut full[HEADER_SIZE..]).await?;
        Ok(full)
    })
    .await
    .context("frame read deadline")?
}

pub fn envelope_plaintext_frame(device_hash: &[u8; 16], payload: &[u8], sequence: u64) -> Vec<u8> {
    let mut env = Vec::with_capacity(16 + 4 + 4 + payload.len());
    env.extend_from_slice(device_hash);
    env.extend_from_slice(b"\x81\xe5\x80\x80");
    env.extend_from_slice(&encode_varint(payload.len()).expect("len"));
    env.extend_from_slice(payload);
    pack_frame(9, sequence, 0, &env)
}

pub fn envelope_rsa_frame(device_hash: &[u8; 16], ciphertext: &[u8], sequence: u64) -> Vec<u8> {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let metadata = encode_tlv(1, &rnd);
    let mut env = Vec::with_capacity(16 + 3 + 4 + metadata.len() + 4 + ciphertext.len());
    env.extend_from_slice(device_hash);
    env.extend_from_slice(b"\x81\xe5\x83");
    env.extend_from_slice(&encode_varint(metadata.len()).expect("meta len"));
    env.extend_from_slice(&metadata);
    env.extend_from_slice(&encode_varint(ciphertext.len()).expect("ct len"));
    env.extend_from_slice(ciphertext);
    pack_frame(9, sequence, 0, &env)
}

/// Returns `(security_mode, security_metadata, body)`.
pub fn unpack_envelope(frame: &[u8]) -> Result<(usize, &[u8], &[u8])> {
    let hdr = FrameHeader::unpack(frame)?;
    if hdr.module != 9 {
        bail!("not a module-9 application frame (got {})", hdr.module);
    }
    let payload = &frame[HEADER_SIZE..];
    if payload.len() < 16 {
        bail!("truncated envelope");
    }
    let mut offset = 16usize;
    let mut values = [0usize; 4];
    for v in &mut values {
        let (val, off) = read_varint(payload, offset)?;
        *v = val;
        offset = off;
    }
    if values[0] != 1 || values[1] != 101 {
        bail!("unsupported envelope version/protocol");
    }
    let meta_len = values[3];
    if offset + meta_len > payload.len() {
        bail!("truncated envelope metadata");
    }
    let metadata = &payload[offset..offset + meta_len];
    offset += meta_len;
    let (body_len, off) = read_varint(payload, offset)?;
    if off + body_len != payload.len() {
        bail!("invalid envelope body length");
    }
    Ok((values[2], metadata, &payload[off..]))
}

pub fn aes256_gcm_encrypt_16(key: &[u8; 32], nonce: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm16::new_from_slice(key).context("init AES-256-GCM-16")?;
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-16 encrypt failed"))
}

pub fn aes256_gcm_decrypt_flex(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    match nonce.len() {
        12 => {
            let cipher = Aes256Gcm12::new_from_slice(key).context("init AES-256-GCM-12")?;
            cipher
                .decrypt(Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| anyhow::anyhow!("AES-256-GCM-12 tag verification failed"))
        }
        16 => {
            let cipher = Aes256Gcm16::new_from_slice(key).context("init AES-256-GCM-16")?;
            cipher
                .decrypt(Nonce::from_slice(nonce), ciphertext)
                .map_err(|_| anyhow::anyhow!("AES-256-GCM-16 tag verification failed"))
        }
        n => bail!("unexpected AES-GCM nonce size: {n}"),
    }
}

pub fn aes256_gcm_encrypt_12(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm12::new_from_slice(key).context("init AES-256-GCM-12")?;
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-12 encrypt failed"))
}

pub fn encrypted_control_frame(
    device_hash: &[u8; 16],
    session_key: &[u8; 32],
    body: &[u8],
    sequence: u64,
) -> Result<Vec<u8>> {
    let nonce = next_nonce_16();
    let metadata = encode_tlv(1, &nonce);
    let ciphertext = aes256_gcm_encrypt_16(session_key, &nonce, body)?;
    let mut env = Vec::with_capacity(16 + 3 + 4 + metadata.len() + 4 + ciphertext.len());
    env.extend_from_slice(device_hash);
    env.extend_from_slice(b"\x81\xe5\x82");
    env.extend_from_slice(&encode_varint(metadata.len())?);
    env.extend_from_slice(&metadata);
    env.extend_from_slice(&encode_varint(ciphertext.len())?);
    env.extend_from_slice(&ciphertext);
    Ok(pack_frame(9, sequence, 0, &env))
}

pub fn decrypt_control_frame(frame: &[u8], session_key: &[u8; 32]) -> Result<Vec<u8>> {
    let (mode, metadata, ciphertext) = unpack_envelope(frame)?;
    if mode != 2 {
        bail!("expected AES control frame (mode=2, got {mode})");
    }
    let nonce = unwrap_tlv(metadata, 1)?;
    aes256_gcm_decrypt_flex(session_key, nonce, ciphertext)
}

pub fn channel_frame(session_key: &[u8; 32], inner_hdr: FrameHeader, plain: &[u8], sequence: u64) -> Result<Vec<u8>> {
    let nonce = next_nonce_12();
    let ct = aes256_gcm_encrypt_12(session_key, &nonce, plain)?;
    let mut payload = Vec::with_capacity(12 + ct.len());
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ct);

    let mut hdr = inner_hdr;
    hdr.length = payload.len() as u32;
    let mut wrapped = Vec::with_capacity(HEADER_SIZE + payload.len());
    wrapped.extend_from_slice(&hdr.pack());
    wrapped.extend_from_slice(&payload);
    Ok(pack_frame(21, sequence, 0, &wrapped))
}

pub fn decode_channel_frame(frame: &[u8], session_key: &[u8; 32]) -> Result<(FrameHeader, Vec<u8>)> {
    if frame.len() < 2 * HEADER_SIZE + 28 {
        bail!("truncated channel frame");
    }
    let outer = FrameHeader::unpack(&frame[..HEADER_SIZE])?;
    if outer.magic != MAGIC || outer.module != 21 || outer.length as usize != frame.len() - HEADER_SIZE {
        bail!("invalid channel framing");
    }
    let inner = FrameHeader::unpack(&frame[HEADER_SIZE..2 * HEADER_SIZE])?;
    if inner.length as usize != frame.len() - 2 * HEADER_SIZE {
        bail!("invalid inner channel length");
    }
    let nonce = &frame[2 * HEADER_SIZE..2 * HEADER_SIZE + 12];
    let ct = &frame[2 * HEADER_SIZE + 12..];
    let plain = aes256_gcm_decrypt_flex(session_key, nonce, ct)?;
    Ok((inner, plain))
}

pub fn bytes_frame(byte_key: &[u8; 32], plain: &[u8], sequence: u32) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&sequence.to_le_bytes());
    OsRng.fill_bytes(&mut nonce[4..]);
    let ct = aes256_gcm_encrypt_12(byte_key, &nonce, plain)?;
    let enc_len = (12 + ct.len()) as u32;
    let mut out = Vec::with_capacity(16 + enc_len as usize);
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&enc_len.to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub enum ByteReadResult {
    Frame { _sequence: u32, plain: Vec<u8> },
    Eof,
}

pub async fn read_bytes_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    byte_key: &[u8; 32],
    timeout: Duration,
) -> Result<ByteReadResult> {
    tokio::time::timeout(timeout, async {
        let mut hdr = [0u8; 16];
        let first = reader.read(&mut hdr[..1]).await?;
        if first == 0 {
            return Ok(ByteReadResult::Eof);
        }
        reader.read_exact(&mut hdr[1..]).await?;
        let magic = u32::from_le_bytes(hdr[0..4].try_into()?);
        let seq = u32::from_le_bytes(hdr[4..8].try_into()?);
        let flags = u32::from_le_bytes(hdr[8..12].try_into()?);
        let size = u32::from_le_bytes(hdr[12..16].try_into()?) as usize;
        if magic != MAGIC || flags != 0 || size < BYTE_CRYPTO_OVERHEAD || size > PREVIEW_MTU + BYTE_CRYPTO_OVERHEAD {
            bail!("unsupported byte data frame (size={size})");
        }
        let mut payload = vec![0u8; size];
        reader.read_exact(&mut payload).await?;
        let plain = aes256_gcm_decrypt_flex(byte_key, &payload[..12], &payload[12..])?;
        Ok(ByteReadResult::Frame { _sequence: seq, plain })
    })
    .await
    .context("byte channel read deadline")?
}

// --- DFile Framing & Crypto (AES-128-GCM with 64x 'A' AAD) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DFileHeader {
    pub kind: u8,
    pub flags: u8,
    pub session: u16,
    pub transaction: u16,
}

pub fn dfile_packet(kind: u8, flags: u8, transaction: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if !(1..=14).contains(&kind) || payload.len() > DFILE_MAX_PAYLOAD {
        bail!("invalid outgoing DFile frame");
    }
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&transaction.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn dfile_settings(encrypt_headers: bool) -> Vec<u8> {
    let mut payload = Vec::with_capacity(100);
    payload.extend_from_slice(&1472u16.to_be_bytes()); // mtu
    payload.extend_from_slice(&2u16.to_be_bytes()); // connection_type = WLAN
    payload.extend_from_slice(&1u32.to_be_bytes()); // version
    payload.extend_from_slice(&0u32.to_be_bytes()); // abm_capability
    payload.extend_from_slice(&0u32.to_be_bytes()); // capability
    payload.extend_from_slice(&1472u32.to_be_bytes()); // data_frame_size
    let caps_check: u32 = if encrypt_headers { 0x100 } else { 0 };
    payload.extend_from_slice(&caps_check.to_be_bytes());
    payload.extend_from_slice(&[0u8; 67]);
    payload.push(u8::from(encrypt_headers));
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    dfile_packet(8, 0, 0, &payload).expect("valid settings")
}

pub fn dfile_encrypt_control(file_key: &[u8; 32], packet: &[u8]) -> Result<Vec<u8>> {
    if packet.len() < 8 {
        bail!("short DFile control packet");
    }
    let kind = packet[0];
    let flags = packet[1];
    let session = u16::from_be_bytes(packet[2..4].try_into()?);
    let transaction = u16::from_be_bytes(packet[4..6].try_into()?);
    let size = u16::from_be_bytes(packet[6..8].try_into()?) as usize;
    if size != packet.len() - 8 {
        bail!("invalid DFile inner frame length");
    }
    let ts_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;
    let mut plain = Vec::with_capacity(8 + packet.len());
    plain.extend_from_slice(&ts_us.to_be_bytes());
    plain.extend_from_slice(packet);

    let nonce = next_nonce_12();
    let cipher = Aes128Gcm12::new_from_slice(&file_key[..16]).context("init DFile AES-128-GCM")?;
    let mut encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: DFILE_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("DFile control encrypt failed"))?;
    encrypted.extend_from_slice(&nonce);

    let mut out = Vec::with_capacity(8 + encrypted.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&transaction.to_be_bytes());
    out.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
    out.extend_from_slice(&encrypted);
    Ok(out)
}

pub fn dfile_decrypt_control(file_key: &[u8; 32], hdr: DFileHeader, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() < 44 {
        bail!("truncated encrypted DFile control");
    }
    let (ct_tag, nonce) = payload.split_at(payload.len() - 12);
    let cipher = Aes128Gcm12::new_from_slice(&file_key[..16]).context("init DFile AES-128-GCM")?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct_tag,
                aad: DFILE_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("DFile control integrity verification failed"))?;
    if plain.len() < 16 {
        bail!("short decrypted DFile control");
    }
    let inner_kind = plain[8];
    let inner_flags = plain[9];
    let inner_session = u16::from_be_bytes(plain[10..12].try_into()?);
    let inner_trans = u16::from_be_bytes(plain[12..14].try_into()?);
    let inner_len = u16::from_be_bytes(plain[14..16].try_into()?) as usize;
    if (inner_kind, inner_flags, inner_session, inner_trans) != (hdr.kind, hdr.flags, hdr.session, hdr.transaction)
        || inner_len != plain.len() - 16
    {
        bail!("DFile authenticated header mismatch");
    }
    Ok(plain[16..].to_vec())
}

pub fn dfile_data_chunk(
    file_key: &[u8; 32],
    content: &[u8],
    sequence: u32,
    flags: u8,
    file_id: u16,
) -> Result<Vec<u8>> {
    if content.is_empty() || content.len() > DFILE_CHUNK_SIZE || !matches!(flags, 0 | 1 | 3) || file_id == 0 {
        bail!("invalid DFile data chunk");
    }
    // Unique deterministic prefix (file_id + sequence) + 6-byte OsRng salt eliminates GCM nonce collision
    let mut nonce = [0u8; 12];
    nonce[0..2].copy_from_slice(&file_id.to_be_bytes());
    nonce[2..6].copy_from_slice(&sequence.to_be_bytes());
    OsRng.fill_bytes(&mut nonce[6..12]);

    let mut plain = Vec::with_capacity(8 + content.len());
    plain.extend_from_slice(&file_id.to_be_bytes());
    plain.extend_from_slice(&sequence.to_be_bytes());
    plain.extend_from_slice(&1u16.to_be_bytes());
    plain.extend_from_slice(content);

    let cipher = Aes128Gcm12::new_from_slice(&file_key[..16]).context("init DFile AES-128-GCM")?;
    let ct_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: DFILE_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("DFile chunk encrypt failed"))?;

    let mut payload = Vec::with_capacity(6 + ct_tag.len() + 12);
    payload.extend_from_slice(&file_id.to_be_bytes());
    payload.extend_from_slice(&sequence.to_be_bytes());
    payload.extend_from_slice(&ct_tag);
    payload.extend_from_slice(&nonce);
    dfile_packet(4, flags, 1, &payload)
}

pub fn dfile_decrypt_data_chunk(
    file_key: &[u8; 32],
    hdr: DFileHeader,
    payload: &[u8],
    expected_seq: u32,
    expected_file_id: u16,
) -> Result<Vec<u8>> {
    if hdr.kind != 4
        || !matches!(hdr.flags, 0 | 1 | 3)
        || hdr.session != 0
        || payload.len() < 42
        || payload.len() > DFILE_MAX_PAYLOAD
    {
        bail!("unsupported DFile data framing");
    }
    let fid = u16::from_be_bytes(payload[0..2].try_into()?);
    let seq = u32::from_be_bytes(payload[2..6].try_into()?);
    if fid != expected_file_id || seq != expected_seq {
        bail!("unexpected DFile chunk sequence/file_id");
    }
    let ct_tag = &payload[6..payload.len() - 12];
    let nonce = &payload[payload.len() - 12..];
    let cipher = Aes128Gcm12::new_from_slice(&file_key[..16]).context("init DFile AES-128-GCM")?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct_tag,
                aad: DFILE_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("DFile data integrity failed"))?;
    if plain.len() < 8 {
        bail!("short decrypted DFile data");
    }
    let inner_fid = u16::from_be_bytes(plain[0..2].try_into()?);
    let inner_seq = u32::from_be_bytes(plain[2..6].try_into()?);
    let inner_trans = u16::from_be_bytes(plain[6..8].try_into()?);
    if inner_fid != expected_file_id || inner_seq != expected_seq || inner_trans != hdr.transaction {
        bail!("DFile authenticated chunk header mismatch");
    }
    Ok(plain[8..].to_vec())
}

pub async fn read_dfile_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<(DFileHeader, Vec<u8>)> {
    tokio::time::timeout(timeout, async {
        let mut hbuf = [0u8; 8];
        reader.read_exact(&mut hbuf).await?;
        let kind = hbuf[0];
        let flags = hbuf[1];
        let session = u16::from_be_bytes(hbuf[2..4].try_into()?);
        let transaction = u16::from_be_bytes(hbuf[4..6].try_into()?);
        let size = u16::from_be_bytes(hbuf[6..8].try_into()?) as usize;
        if !(1..=14).contains(&kind) || size > DFILE_MAX_PAYLOAD {
            bail!("invalid DFile framing (kind={kind}, size={size})");
        }
        let mut payload = vec![0u8; size];
        reader.read_exact(&mut payload).await?;
        Ok((
            DFileHeader {
                kind,
                flags,
                session,
                transaction,
            },
            payload,
        ))
    })
    .await
    .context("DFile read deadline")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_and_tlv_roundtrip() {
        for v in [0usize, 1, 101, 127, 128, 300, 65535, 1_000_000] {
            let enc = encode_varint(v).unwrap();
            let (dec, off) = read_varint(&enc, 0).unwrap();
            assert_eq!(dec, v);
            assert_eq!(off, enc.len());
        }
        let body = encode_tlv(7, b"hello");
        assert_eq!(unwrap_tlv(&body, 7).unwrap(), b"hello");
    }

    #[test]
    fn control_and_dfile_crypto_roundtrip() {
        let key = [0x42u8; 32];
        let hash = *b"0123456789ABCDEF";
        let frame = encrypted_control_frame(&hash, &key, b"test-payload", 1).unwrap();
        assert_eq!(decrypt_control_frame(&frame, &key).unwrap(), b"test-payload");

        let chunk = dfile_data_chunk(&key, b"hello dfile", 16384, 3, 2).unwrap();
        let hdr = DFileHeader {
            kind: chunk[0],
            flags: chunk[1],
            session: u16::from_be_bytes([chunk[2], chunk[3]]),
            transaction: u16::from_be_bytes([chunk[4], chunk[5]]),
        };
        let dec = dfile_decrypt_data_chunk(&key, hdr, &chunk[8..], 16384, 2).unwrap();
        assert_eq!(dec, b"hello dfile");

        let ctrl = dfile_encrypt_control(&key, &dfile_packet(6, 0, 1, &[0, 1]).unwrap()).unwrap();
        let chdr = DFileHeader {
            kind: ctrl[0],
            flags: ctrl[1],
            session: u16::from_be_bytes([ctrl[2], ctrl[3]]),
            transaction: u16::from_be_bytes([ctrl[4], ctrl[5]]),
        };
        assert_eq!(dfile_decrypt_control(&key, chdr, &ctrl[8..]).unwrap(), &[0, 1]);
    }
}
