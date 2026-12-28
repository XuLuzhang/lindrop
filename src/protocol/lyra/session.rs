// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Lyra normal (Everyone) mode session & P-256 ECDH + HKDF-SHA256 key agreement.
//!
//! Ported from GPL-3.0 upstream `TakeruF/androp` (`lyra_session.py`, `lyra_receiver.py`).

use crate::protocol::lyra::control::{
    Control, PbMap, PbVal, envelope, norm_pb_u32, pb_bytes, pb_fields, pb_message, pb_u64, unpack,
};
use tracing::{info, warn};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{Result, bail};
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::RngCore;
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const PHONE_SERVICE: &[u8] = b"com.miui.mishare.connectivity:miLyraShareTransfer";
pub const EVERYONE: u64 = 48;
pub const LOCAL: u64 = 0x170002;
pub const APP_ID: &str = "local.lindrop.lyra";

const HKDF_SALT: [u8; 32] = [
    0x5e, 0xd5, 0xa3, 0xf8, 0x36, 0xf6, 0xb5, 0x4f, 0x7b, 0x1e, 0xfa, 0xd0, 0x27, 0x14, 0xd5, 0x17,
    0x7b, 0x8a, 0x1f, 0x0f, 0x19, 0xe3, 0x69, 0xcc, 0x0b, 0xe8, 0xd9, 0x8b, 0xa6, 0x29, 0x73, 0x17,
];

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn aes256_gcm_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("aes256_key"))?;
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext)
        .map_err(|_| anyhow::anyhow!("aes256_encrypt"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn aes256_gcm_decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 28 {
        bail!("short_ciphertext");
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("aes256_key"))?;
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| anyhow::anyhow!("aes256_decrypt"))
}

pub struct Agreement {
    secret: EphemeralSecret,
    nonce: [u8; 32],
}

impl Agreement {
    pub fn new() -> Self {
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self {
            secret: EphemeralSecret::random(&mut rand::rngs::OsRng),
            nonce,
        }
    }

    pub fn offer(&self, responder: bool) -> Vec<u8> {
        let pubkey = p256::PublicKey::from(&self.secret);
        let point = pubkey.to_encoded_point(false);
        let key_msg = pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Bytes(point.as_bytes().to_vec()))]);
        let suite = pb_message(&[
            (1, PbVal::Int(1)),
            (2, PbVal::Bytes(self.nonce.to_vec())),
            (3, PbVal::Int(32)),
            (4, PbVal::Int(2)),
            (5, PbVal::Bytes(key_msg)),
        ]);
        let phase_val = if responder { 2 } else { 1 };
        let phase_tag = if responder { 3 } else { 2 };
        let proposal = pb_message(&[
            (1, PbVal::Int(phase_val)),
            (phase_tag, PbVal::Bytes(pb_message(&[(1, PbVal::Bytes(suite))]))),
        ]);
        pb_message(&[(1, PbVal::Int(5)), (2, PbVal::Int(6)), (8, PbVal::Bytes(proposal))])
    }

    pub fn finish(&self, data: &[u8], responder: bool) -> Result<[u8; 32]> {
        let response = pb_fields(data)?;
        if pb_u64(&response, 1) != Some(5) || pb_u64(&response, 2) != Some(6) {
            bail!("agreement_response");
        }
        let phase = pb_fields(pb_bytes(&response, 8).ok_or_else(|| anyhow::anyhow!("agreement_phase"))?)?;
        let expect_phase = if responder { 1 } else { 2 };
        let expect_tag = if responder { 2 } else { 3 };
        if pb_u64(&phase, 1) != Some(expect_phase) {
            bail!("agreement_phase");
        }
        let suite_wrap = pb_fields(pb_bytes(&phase, expect_tag).ok_or_else(|| anyhow::anyhow!("agreement_suite"))?)?;
        let suite = pb_fields(pb_bytes(&suite_wrap, 1).ok_or_else(|| anyhow::anyhow!("agreement_suite"))?)?;
        if pb_u64(&suite, 1) != Some(1) || pb_u64(&suite, 3) != Some(32) || pb_u64(&suite, 4) != Some(2) {
            bail!("unsupported_suite");
        }
        let peer_nonce = pb_bytes(&suite, 2).ok_or_else(|| anyhow::anyhow!("invalid_nonce"))?;
        if peer_nonce.len() != 32 {
            bail!("invalid_nonce");
        }
        let key_map = pb_fields(pb_bytes(&suite, 5).ok_or_else(|| anyhow::anyhow!("invalid_public_key"))?)?;
        let raw_pub = pb_bytes(&key_map, 2).ok_or_else(|| anyhow::anyhow!("invalid_public_key"))?;
        if pb_u64(&key_map, 1) != Some(1) || raw_pub.len() != 65 || raw_pub[0] != 0x04 {
            bail!("invalid_public_key");
        }
        let peer_pub = p256::PublicKey::from_sec1_bytes(raw_pub).map_err(|_| anyhow::anyhow!("invalid_public_key"))?;
        let shared = self.secret.diffie_hellman(&peer_pub);
        let mut ctx = [0u8; 64];
        if responder {
            ctx[..32].copy_from_slice(peer_nonce);
            ctx[32..].copy_from_slice(&self.nonce);
        } else {
            ctx[..32].copy_from_slice(&self.nonce);
            ctx[32..].copy_from_slice(peer_nonce);
        }
        let hk = Hkdf::<Sha256>::new(Some(&HKDF_SALT), shared.raw_secret_bytes());
        let mut okm = [0u8; 32];
        hk.expand(&ctx, &mut okm).map_err(|_| anyhow::anyhow!("hkdf_expand"))?;
        Ok(okm)
    }
}

/// Initiator session (PC -> Xiaomi phone/tablet).
pub struct Session {
    pub control: Control,
    pub remote: Option<u64>,
    pub key: Option<[u8; 32]>,
}

impl Session {
    pub fn new(control: Control) -> Self {
        Self { control, remote: None, key: None }
    }

    pub fn logical(&self, kind: u64, tag: u32, payload: &[u8]) -> Result<Vec<u8>> {
        let mut body = pb_message(&[(1, PbVal::Int(kind)), (tag, PbVal::Bytes(payload.to_vec()))]);
        let mut header = vec![(1u32, PbVal::Int(1))];
        if let Some(r) = self.remote {
            header.push((2, PbVal::Int(r)));
        }
        header.push((3, PbVal::Int(LOCAL)));
        if let Some(ref k) = self.key {
            body = aes256_gcm_encrypt(k, &body)?;
            header.push((4, PbVal::Int(1)));
        }
        header.push((5, PbVal::Bytes(body)));
        envelope(17, &pb_message(&header))
    }

    pub async fn request(&mut self, kind: u64, tag: u32, payload: &[u8], expected: u64) -> Result<PbMap> {
        let pkt = self.logical(kind, tag, payload)?;
        let (family, outer) = self.control.exchange(&pkt).await?;
        if family != 17 {
            bail!("expected_logical");
        }
        let peer = pb_u64(&outer, 1)
            .and_then(norm_pb_u32)
            .ok_or_else(|| anyhow::anyhow!("remote_id"))?;
        if peer == 0 {
            bail!("remote_id");
        }
        if let Some(prev) = self.remote
            && prev != peer
        {
            bail!("remote_changed");
        }
        self.remote = Some(peer);
        let raw = pb_bytes(&outer, 5).ok_or_else(|| anyhow::anyhow!("missing_payload"))?;
        let protected = pb_u64(&outer, 4).unwrap_or(0);
        if protected != u64::from(self.key.is_some()) {
            bail!("protection_mismatch");
        }
        let plain = if let Some(ref k) = self.key {
            aes256_gcm_decrypt(k, raw)?
        } else {
            raw.to_vec()
        };
        let inner = pb_fields(&plain)?;
        if pb_u64(&inner, 1) == Some(4) {
            bail!("remote_closed");
        }
        if pb_u64(&inner, 1) != Some(expected) {
            bail!("unexpected_reply");
        }
        Ok(inner)
    }

    pub async fn negotiate(&mut self, medium: u16, device_name: &[u8]) -> Result<()> {
        if self.remote.is_some() || self.key.is_some() || (medium != 128 && medium != 256) {
            bail!("invalid_negotiate_state");
        }
        let mut rnd = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let dev_id = hex::encode_upper(rnd);
        let device = pb_message(&[
            (2, PbVal::Bytes(dev_id.into_bytes())),
            (5, PbVal::Int(21)),
            (6, PbVal::Bytes(device_name.to_vec())),
        ]);
        let info = pb_message(&[
            (1, PbVal::Int(now_millis())),
            (2, PbVal::Bytes(device)),
            (3, PbVal::Int(medium as u64)),
            (5, PbVal::Int(128)),
        ]);
        let sync_frame = envelope(9, &pb_message(&[(1, PbVal::Int(LOCAL - 1)), (2, PbVal::Int(1)), (3, PbVal::Bytes(info))]))?;
        let (family, physical) = self.control.exchange(&sync_frame).await?;
        if family != 9 || pb_u64(&physical, 2) != Some(2) {
            bail!("sync_reply");
        }

        let query = pb_message(&[
            (1, PbVal::Int(10000)),
            (2, PbVal::Int(EVERYONE)),
            (4, PbVal::Bytes(PHONE_SERVICE.to_vec())),
            (5, PbVal::Bytes(Vec::new())),
        ]);
        let res = self.request(5, 6, &query, 5).await?;
        let neg = pb_fields(pb_bytes(&res, 6).ok_or_else(|| anyhow::anyhow!("trust_mode"))?)?;
        if pb_u64(&neg, 2) != Some(EVERYONE) {
            bail!("trust_mode");
        }

        let agreement = Agreement::new();
        let auth = pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Bytes(agreement.offer(false)))]);
        let res = self.request(6, 7, &auth, 6).await?;
        let peer_auth = pb_fields(pb_bytes(&res, 7).ok_or_else(|| anyhow::anyhow!("agreement_reply"))?)?;
        let peer_data = pb_bytes(&peer_auth, 2).ok_or_else(|| anyhow::anyhow!("agreement_reply"))?;
        self.key = Some(agreement.finish(peer_data, false)?);
        Ok(())
    }

    pub async fn open_service(&mut self, app_id: &str, build_digest: &[u8; 32]) -> Result<()> {
        if self.key.is_none() || app_id.is_empty() {
            bail!("missing_key");
        }
        let profile = hex::decode("0100ffff0000001500030000000000040000ff00000600010000000101")?;
        let digest_colon = build_digest.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let identity = pb_message(&[
            (1, PbVal::Int(2)),
            (2, PbVal::Bytes(app_id.as_bytes().to_vec())),
            (3, PbVal::Bytes(digest_colon.into_bytes())),
            (5, PbVal::Bytes(profile)),
        ]);
        let req = pb_message(&[
            (1, PbVal::Int(1)),
            (2, PbVal::Bytes(PHONE_SERVICE.to_vec())),
            (3, PbVal::Bytes(identity)),
            (4, PbVal::Int(EVERYONE)),
            (5, PbVal::Int(10000)),
            (6, PbVal::Int(128)),
        ]);
        let reply = self.request(1, 2, &req, 2).await?;
        let body = pb_fields(pb_bytes(&reply, 3).ok_or_else(|| anyhow::anyhow!("service_rejected"))?)?;
        if pb_u64(&body, 1).unwrap_or(0) != 0 {
            bail!("service_rejected");
        }
        Ok(())
    }
}

/// Responder session (Xiaomi phone/tablet -> PC).
pub struct ReceiverSession {
    pub control: Control,
    pub remote: Option<u64>,
    pub connection: u64,
    pub key: Option<[u8; 32]>,
    pub inline_port: Option<Vec<u8>>,
}

impl ReceiverSession {
    pub fn new(control: Control) -> Self {
        Self {
            control,
            remote: None,
            connection: 0,
            key: None,
            inline_port: None,
        }
    }

    pub async fn logical_request(&mut self, kind: u64, tag: u32) -> Result<PbMap> {
        let frame = self.control.read(Duration::from_secs(6)).await?;
        let (family, outer) = unpack(&frame)?;
        if family != 17 || pb_u64(&outer, 4).unwrap_or(0) != u64::from(self.key.is_some()) {
            bail!("logical_header");
        }
        if self.remote.is_none() {
            let remote = pb_u64(&outer, 1).ok_or_else(|| anyhow::anyhow!("logical_id"))?;
            let conn = pb_u64(&outer, 3)
                .and_then(norm_pb_u32)
                .ok_or_else(|| anyhow::anyhow!("logical_id"))?;
            if !(1..=255).contains(&remote) || conn == 0 || pb_u64(&outer, 2).unwrap_or(0) != 0 {
                bail!("logical_id");
            }
            self.remote = Some(remote);
            self.connection = conn;
        } else if pb_u64(&outer, 1) != self.remote
            || pb_u64(&outer, 2) != Some(1)
            || pb_u64(&outer, 3).and_then(norm_pb_u32) != Some(self.connection)
        {
            bail!("logical_changed");
        }
        let raw = pb_bytes(&outer, 5).ok_or_else(|| anyhow::anyhow!("payload"))?;
        let plain = if let Some(ref k) = self.key {
            aes256_gcm_decrypt(k, raw)?
        } else {
            raw.to_vec()
        };
        let inner = pb_fields(&plain)?;
        if pb_u64(&inner, 1) != Some(kind) {
            bail!("request_type");
        }
        let sub = pb_bytes(&inner, tag).ok_or_else(|| anyhow::anyhow!("missing_tag"))?;
        pb_fields(sub)
    }

    pub async fn reply(&mut self, kind: u64, tag: u32, payload: &[u8]) -> Result<()> {
        let remote = self.remote.ok_or_else(|| anyhow::anyhow!("missing_remote"))?;
        let mut body = pb_message(&[(1, PbVal::Int(kind)), (tag, PbVal::Bytes(payload.to_vec()))]);
        let mut header = vec![
            (1u32, PbVal::Int(1)),
            (2, PbVal::Int(remote)),
            (3, PbVal::Int(self.connection)),
        ];
        if let Some(ref k) = self.key {
            body = aes256_gcm_encrypt(k, &body)?;
            header.push((4, PbVal::Int(1)));
        }
        header.push((5, PbVal::Bytes(body)));
        let frame = envelope(17, &pb_message(&header))?;
        self.control.write(&frame).await
    }

    pub async fn accept_service(&mut self, ident: [u8; 4], label: &[u8]) -> Result<()> {
        let sync_frame = self.control.read(Duration::from_secs(6)).await?;
        let (family, physical) = unpack(&sync_frame)?;
        if family != 9 || pb_u64(&physical, 2) != Some(1) {
            bail!("sync_request");
        }
        let info = pb_fields(pb_bytes(&physical, 3).ok_or_else(|| anyhow::anyhow!("sync_info"))?)?;
        let medium = pb_u64(&info, 3).ok_or_else(|| anyhow::anyhow!("medium"))?;
        if medium != 128 && medium != 256 {
            bail!("medium");
        }
        let device = pb_message(&[
            (2, PbVal::Bytes(hex::encode_upper(ident).into_bytes())),
            (5, PbVal::Int(21)),
            (6, PbVal::Bytes(label.to_vec())),
        ]);
        let reply_body = pb_message(&[
            (1, PbVal::Int(now_millis())),
            (2, PbVal::Bytes(device)),
            (3, PbVal::Int(medium)),
        ]);
        let sync_reply = envelope(
            9,
            &pb_message(&[
                (1, PbVal::Int(0x170001)),
                (2, PbVal::Int(2)),
                (4, PbVal::Bytes(reply_body)),
            ]),
        )?;
        self.control.write(&sync_reply).await?;

        let query = self.logical_request(5, 6).await?;
        let service = pb_bytes(&query, 4).ok_or_else(|| anyhow::anyhow!("service"))?.to_vec();
        if !service.ends_with(b":miLyraShareTransfer") || service.len() > 128 {
            bail!("service");
        }
        if pb_u64(&query, 2) != Some(EVERYONE) {
            bail!("trust_mode");
        }
        self.reply(
            5,
            6,
            &pb_message(&[(1, PbVal::Int(10000)), (2, PbVal::Int(EVERYONE)), (5, PbVal::Bytes(Vec::new()))]),
        )
        .await?;

        let auth = self.logical_request(6, 7).await?;
        let peer_offer = pb_bytes(&auth, 2).ok_or_else(|| anyhow::anyhow!("agreement_offer"))?;
        let agreement = Agreement::new();
        let derived = agreement.finish(peer_offer, true)?;
        self.reply(6, 7, &pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Bytes(agreement.offer(true)))]))
            .await?;
        self.key = Some(derived);

        let req = self.logical_request(1, 2).await?;
        if pb_bytes(&req, 2) != Some(service.as_slice()) || pb_u64(&req, 4) != Some(EVERYONE) {
            bail!("service_mismatch");
        }
/// Tolerantly scan a protobuf message for a length-delimited field `target_tag`,
/// even if other tags in the message repeat (e.g. HyperOS identity capability lists).
fn extract_pb_bytes_field(data: &[u8], target_tag: u32) -> Option<Vec<u8>> {
    fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
        let mut val = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *buf.get(*pos)?;
            *pos += 1;
            if shift == 63 && b > 1 {
                return None;
            }
            val |= ((b & 0x7F) as u64) << shift;
            if b < 128 {
                return Some(val);
            }
        }
        None
    }
    let mut pos = 0;
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let tag = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        match wire {
            0 => {
                read_varint(data, &mut pos)?;
            }
            1 => pos = pos.checked_add(8)?,
            5 => pos = pos.checked_add(4)?,
            2 => {
                let len = read_varint(data, &mut pos)? as usize;
                let end = pos.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                if tag == target_tag {
                    return Some(data[pos..end].to_vec());
                }
                pos = end;
            }
            _ => return None,
        }
        if pos > data.len() {
            return None;
        }
    }
    None
}

        if let Some(id_bytes) = pb_bytes(&req, 3) {
            self.inline_port = match pb_fields(id_bytes) {
                Ok(id_map) => pb_bytes(&id_map, 10).map(|b| b.to_vec()),
                Err(err) => {
                    warn!("[小米互传] identity protobuf 含重复/扩展字段 ({err})，启用容错扫描提取 tag 10");
                    extract_pb_bytes_field(id_bytes, 10)
                }
            };
        }
        let our_id = pb_message(&[
            (1, PbVal::Int(2)),
            (2, PbVal::Bytes(APP_ID.as_bytes().to_vec())),
            (6, PbVal::Int(1)),
        ]);
        self.reply(2, 3, &pb_message(&[(2, PbVal::Bytes(our_id)), (3, PbVal::Int(1))]))
            .await?;

        let ack = self.logical_request(3, 4).await?;
        if pb_u64(&ack, 1).unwrap_or(0) != 0 {
            bail!("ack_failed");
        }
        info!(
            "[小米互传] 握手完成 medium={medium} remote={:?} conn={} has_inline_port={}",
            self.remote,
            self.connection,
            self.inline_port.is_some()
        );
        Ok(())
    }
}
