// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Huawei Share LAN receiver: RSA/AES-GCM handshake, byte preview channel, and DFile batch streaming.

use crate::fs_safe::{available_disk_space, publish_exclusive, sanitize_received_filename};
use crate::protocol::huawei::crypto::{
    ByteReadResult, DFileHeader, FrameHeader, Identity, MAGIC, META_ACK, META_ACK_TEXT, META_INFO,
    PREVIEW_MTU, aes256_gcm_encrypt_16, bytes_frame, channel_frame, decode_channel_frame,
    decode_tlvs, decrypt_control_frame, dfile_decrypt_control, dfile_decrypt_data_chunk,
    dfile_encrypt_control, dfile_packet, dfile_settings, encode_tlv, encrypted_control_frame,
    envelope_plaintext_frame, envelope_rsa_frame, pack_frame, peer_trust_fingerprint,
    read_bytes_frame, read_dfile_frame, read_frame, unpack_envelope, unwrap_tlv,
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use pkcs8::{DecodePublicKey, EncodePublicKey};
use rand::RngCore;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPublicKey};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub struct ReceiveOffer {
    pub file_count: usize,
    pub total_bytes: u64,
    pub peer_fingerprint: String,
}

pub struct ReceivedFile {
    pub path: String,
    pub bytes: u64,
}

pub struct ReceiveResult {
    pub peer_fingerprint: String,
    pub files: Vec<ReceivedFile>,
    pub total_bytes: u64,
    pub accepted: bool,
}

struct HandshakeState {
    session_key: [u8; 32],
    offer: ReceiveOffer,
}

async fn write_all_flush<W: AsyncWrite + Unpin>(stream: &mut W, data: &[u8]) -> Result<()> {
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn perform_handshake(stream: &mut TcpStream, identity: &Identity) -> Result<HandshakeState> {
    let opening = read_frame(stream, Duration::from_secs(6)).await?;
    let hdr = FrameHeader::unpack(&opening)?;
    let opening_json: Value = serde_json::from_slice(trim_nul(&opening[24..]))?;
    if hdr.module != 8
        || opening_json.get("CODE").and_then(Value::as_i64) != Some(4)
        || opening_json.get("DST_BUS_NAME").and_then(Value::as_str) != Some("IShareEcologyAuthSession")
    {
        bail!("unsupported Huawei receive session");
    }

    let id_lower = identity.recv_identity.to_lowercase();
    let reply_json = serde_json::json!({
        "CODE": 4,
        "DEVICE_ID": id_lower,
        "PEER_NETWORK_ID": id_lower,
        "API_VERSION": 2,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2
    });
    let mut reply_bytes = reply_json.to_string().into_bytes();
    reply_bytes.push(0);
    write_all_flush(stream, &pack_frame(8, 0, 1, &reply_bytes)).await?;

    // Capabilities request -> reply
    let cap_pkt = read_frame(stream, Duration::from_secs(8)).await?;
    let (mode, _, body) = unpack_envelope(&cap_pkt)?;
    if mode != 0 {
        bail!("expected plaintext capability request");
    }
    unwrap_tlv(body, 2)?;
    let cap_reply = encode_tlv(3, &encode_tlv(1, b""));
    write_all_flush(stream, &envelope_plaintext_frame(&identity.device_hash, &cap_reply, 0)).await?;

    // Peer public key -> reply our public key
    let pub_pkt = read_frame(stream, Duration::from_secs(8)).await?;
    let (mode, _, body) = unpack_envelope(&pub_pkt)?;
    if mode != 0 {
        bail!("expected public key request");
    }
    let peer_der = unwrap_tlv(unwrap_tlv(body, 6)?, 1)?;
    let peer_pub = RsaPublicKey::from_public_key_der(peer_der).context("parse peer RSA public key")?;
    if !matches!(peer_pub.size(), 256 | 384 | 512) {
        bail!("unsupported peer RSA key size ({} bytes)", peer_pub.size());
    }
    let pub_reply = encode_tlv(6, &encode_tlv(2, &identity.public_der));
    write_all_flush(stream, &envelope_plaintext_frame(&identity.device_hash, &pub_reply, 0)).await?;

    // RSA challenge -> reply AES-256-GCM encrypted session key
    let ch_pkt = read_frame(stream, Duration::from_secs(8)).await?;
    let (mode, _, ct) = unpack_envelope(&ch_pkt)?;
    if mode != 3 {
        bail!("expected RSA challenge (mode=3)");
    }
    let oaep_dec = Oaep::new::<Sha256>();
    let ch_plain = identity
        .private_key
        .decrypt(oaep_dec, ct)
        .context("decrypt RSA challenge")?;
    let ch_bytes = unwrap_tlv(unwrap_tlv(&ch_plain, 6)?, 3)?;
    if ch_bytes.len() != 48 {
        bail!("invalid RSA challenge length: {}", ch_bytes.len());
    }
    let ch_nonce: [u8; 16] = ch_bytes[..16].try_into()?;
    let ch_key: [u8; 32] = ch_bytes[16..48].try_into()?;

    let mut session_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut session_key);
    let enc_session = aes256_gcm_encrypt_16(&ch_key, &ch_nonce, &session_key)?;
    let enc_reply_plain = encode_tlv(6, &encode_tlv(4, &enc_session));
    let enc_reply = {
        let mut rng = rand::rngs::OsRng;
        peer_pub
            .encrypt(&mut rng, Oaep::new::<Sha256>(), &enc_reply_plain)
            .context("encrypt session key response")?
    };
    write_all_flush(stream, &envelope_rsa_frame(&identity.device_hash, &enc_reply, 0)).await?;

    // Encrypted offer (tag 7)
    let offer_pkt = read_frame(stream, Duration::from_secs(10)).await?;
    let offer_plain = decrypt_control_frame(&offer_pkt, &session_key)?;
    let pairs = decode_tlvs(unwrap_tlv(&offer_plain, 7)?)?;
    let mut fields: HashMap<usize, &[u8]> = HashMap::new();
    for (k, v) in pairs {
        if fields.insert(k, v).is_some() {
            bail!("duplicate offer TLV field");
        }
    }
    let count: usize = std::str::from_utf8(fields.get(&3).copied().unwrap_or(b""))?
        .parse()
        .context("invalid offer count")?;
    let total_bytes: u64 = std::str::from_utf8(fields.get(&4).copied().unwrap_or(b""))?
        .parse()
        .context("invalid offer total size")?;
    if count == 0 || count > u16::MAX as usize {
        bail!("offer count out of DFile range");
    }

    let canonical_peer_der = peer_pub.to_public_key_der()?;
    let peer_fingerprint = peer_trust_fingerprint(canonical_peer_der.as_bytes());
    Ok(HandshakeState {
        session_key,
        offer: ReceiveOffer {
            file_count: count,
            total_bytes,
            peer_fingerprint,
        },
    })
}

fn trim_nul(mut data: &[u8]) -> &[u8] {
    while let Some(rest) = data.strip_suffix(&[0]) {
        data = rest;
    }
    data
}

fn decode_b64_key(val: &Value) -> Result<[u8; 32]> {
    let s = val.get("SESSION_KEY").and_then(Value::as_str).context("missing SESSION_KEY")?;
    let raw = base64::engine::general_purpose::STANDARD.decode(s)?;
    if raw.len() != 32 {
        bail!("unexpected channel key length");
    }
    Ok(raw.try_into().unwrap())
}

struct IncomingEntry {
    name: String,
    size: u64,
}

struct DFileBatchReceiver {
    expected_count: usize,
    expected_total: u64,
    file_key: [u8; 32],
    staging_dir: PathBuf,
    dest_dir: PathBuf,
    settings_agreed: bool,
    transaction: Option<u16>,
    metadata: BTreeMap<u16, IncomingEntry>,
    seen_name_keys: HashSet<String>,
    written: HashMap<u16, u64>,
    sequences: HashMap<u16, u32>,
    writers: HashMap<u16, File>,
    complete: HashSet<u16>,
    published: HashSet<u16>,
    saved_files: Vec<ReceivedFile>,
    done_sent: bool,
    done_ack_verified: bool,
}

impl DFileBatchReceiver {
    fn new(
        expected_count: usize,
        expected_total: u64,
        file_key: [u8; 32],
        staging_dir: PathBuf,
        dest_dir: PathBuf,
    ) -> Result<Self> {
        let free = available_disk_space(&staging_dir)?;
        let needed = expected_total.saturating_add(16 * 1024 * 1024);
        if free < needed {
            bail!("not enough disk space for incoming files");
        }
        Ok(Self {
            expected_count,
            expected_total,
            file_key,
            staging_dir,
            dest_dir,
            settings_agreed: false,
            transaction: None,
            metadata: BTreeMap::new(),
            seen_name_keys: HashSet::new(),
            written: HashMap::new(),
            sequences: HashMap::new(),
            writers: HashMap::new(),
            complete: HashSet::new(),
            published: HashSet::new(),
            saved_files: Vec::new(),
            done_sent: false,
            done_ack_verified: false,
        })
    }

    fn received_bytes(&self) -> u64 {
        self.written.values().fold(0u64, |acc, &v| acc.saturating_add(v))
    }

    fn parse_batch_header(&self, payload: &[u8]) -> Result<Vec<(u16, IncomingEntry)>> {
        if payload.len() < 14 {
            bail!("short DFile batch header");
        }
        let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if count != self.expected_count {
            bail!("batch count mismatch");
        }
        let mut offset = 2usize;
        let mut out = Vec::new();
        while offset < payload.len() {
            if payload.len() - offset < 12 {
                bail!("truncated batch metadata");
            }
            let fid = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let size = u64::from_be_bytes(payload[offset + 2..offset + 10].try_into()?);
            let name_len = u16::from_be_bytes([payload[offset + 10], payload[offset + 11]]) as usize;
            offset += 12;
            if offset + name_len > payload.len() {
                bail!("truncated batch filename");
            }
            let raw_name = std::str::from_utf8(&payload[offset..offset + name_len])
                .context("non-UTF-8 batch filename")?;
            offset += name_len;
            let name = sanitize_received_filename(raw_name)?;
            if fid == 0 || (fid as usize) > self.expected_count {
                bail!("batch file ID out of range");
            }
            out.push((fid, IncomingEntry { name, size }));
        }
        Ok(out)
    }

    fn publish_completed(&mut self) -> Result<()> {
        if self.metadata.len() != self.expected_count {
            return Ok(());
        }
        let mut ready: Vec<u16> = self.complete.difference(&self.published).copied().collect();
        ready.sort_unstable();
        for fid in ready {
            if let Some(mut f) = self.writers.remove(&fid) {
                let _ = f.flush();
                let _ = f.sync_all();
            }
            let entry = self.metadata.get(&fid).context("missing metadata")?;
            let src = self.staging_dir.join(fid.to_string());
            let final_path = publish_exclusive(&src, &self.dest_dir, &entry.name)?;
            self.saved_files.push(ReceivedFile {
                path: final_path.to_string_lossy().into_owned(),
                bytes: entry.size,
            });
            self.published.insert(fid);
        }
        Ok(())
    }

    async fn process_frame(
        &mut self,
        writer: &mut OwnedWriteHalf,
        hdr: DFileHeader,
        payload: Vec<u8>,
        preview_ack_sent: bool,
    ) -> Result<bool> {
        let DFileHeader {
            kind,
            flags,
            session,
            transaction: trans,
        } = hdr;

        match kind {
            8 if !self.settings_agreed => {
                if payload.len() < 100
                    || u16::from_be_bytes([payload[2], payload[3]]) != 2
                    || (u32::from_be_bytes(payload[20..24].try_into()?) & 0x100) == 0
                    || payload[91] != 1
                    || (u32::from_be_bytes(payload[96..100].try_into()?) & 1) == 0
                {
                    bail!("unsupported encrypted WLAN DFile settings");
                }
                write_all_flush(writer, &dfile_settings(true)).await?;
                self.settings_agreed = true;
            }
            11 => {}
            1 if self.settings_agreed && preview_ack_sent && !self.done_sent => {
                if session != 0 || flags != 0 || self.transaction.is_some_and(|t| t != trans) {
                    bail!("batch header transaction mismatch");
                }
                self.transaction = Some(trans);
                let dec = dfile_decrypt_control(&self.file_key, hdr, &payload)?;
                let parsed = self.parse_batch_header(&dec)?;
                let mut ack_ids = Vec::with_capacity(parsed.len() * 2);
                for (fid, entry) in parsed {
                    if let Some(prev) = self.metadata.get(&fid) {
                        if prev.name != entry.name || prev.size != entry.size {
                            bail!("batch file ID changed");
                        }
                    } else {
                        let _ = self.seen_name_keys.insert(entry.name.clone());
                        let stage = self.staging_dir.join(fid.to_string());
                        OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(&stage)?;
                        self.written.insert(fid, 0);
                        self.sequences.insert(fid, 0);
                        if entry.size == 0 {
                            self.complete.insert(fid);
                        }
                        self.metadata.insert(fid, entry);
                    }
                    ack_ids.extend_from_slice(&fid.to_be_bytes());
                }
                let total = self
                    .metadata
                    .values()
                    .try_fold(0u64, |acc, e| acc.checked_add(e.size))
                    .context("batch metadata total overflow")?;
                if total > self.expected_total
                    || (self.metadata.len() == self.expected_count && total != self.expected_total)
                {
                    bail!("batch metadata total differs from accepted offer");
                }
                let ack = dfile_encrypt_control(&self.file_key, &dfile_packet(2, 0, trans, &ack_ids)?)?;
                write_all_flush(writer, &ack).await?;
            }
            4 if self.settings_agreed && self.transaction == Some(trans) && !self.done_sent => {
                if payload.len() < 6 {
                    bail!("short batch DATA frame");
                }
                let fid = u16::from_be_bytes([payload[0], payload[1]]);
                let entry = self.metadata.get(&fid).context("unexpected batch DATA file ID")?;
                if self.complete.contains(&fid) {
                    bail!("DATA received for already-completed file ID");
                }
                let seq = *self.sequences.get(&fid).unwrap_or(&0);
                let chunk = dfile_decrypt_data_chunk(&self.file_key, hdr, &payload, seq, fid)?;
                let cur = *self.written.get(&fid).unwrap_or(&0);
                let next_written = cur
                    .checked_add(chunk.len() as u64)
                    .context("batch DATA size overflow")?;
                if chunk.is_empty() || next_written > entry.size {
                    bail!("batch DATA size exceeded");
                }
                let is_end = next_written == entry.size;
                let expected_flag = if is_end { 3 } else if seq == 0 { 0 } else { 1 };
                if flags != expected_flag {
                    bail!("batch DATA boundary flag mismatch");
                }
                let next_seq = seq.checked_add(1).context("batch DATA sequence overflow")?;
                if self.writers.len() >= 32 && !self.writers.contains_key(&fid) {
                    self.writers.clear();
                }
                let fwriter = match self.writers.entry(fid) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        let f = OpenOptions::new().append(true).open(self.staging_dir.join(fid.to_string()))?;
                        e.insert(f)
                    }
                };
                fwriter.write_all(&chunk)?;
                self.written.insert(fid, next_written);
                self.sequences.insert(fid, next_seq);
                if is_end {
                    self.complete.insert(fid);
                }
            }
            7 if self.done_sent && self.transaction == Some(trans) && session == 0 && flags == 0 => {
                let dec = dfile_decrypt_control(&self.file_key, hdr, &payload)?;
                if !dec.is_empty() {
                    bail!("invalid batch DONE ACK");
                }
                self.done_ack_verified = true;
                return Ok(true);
            }
            9 => bail!("对方已取消传输"),
            _ => bail!("unsupported DFile receive stage (kind={kind})"),
        }

        if !self.done_sent {
            self.publish_completed()?;
            if self.published.len() == self.expected_count {
                let mut ids: Vec<u16> = self.complete.iter().copied().collect();
                ids.sort_unstable();
                let trans_id = self.transaction.unwrap_or(1);
                for part in ids.chunks(7000) {
                    let mut raw = Vec::with_capacity(part.len() * 2);
                    for &id in part {
                        raw.extend_from_slice(&id.to_be_bytes());
                    }
                    let done_pkt = dfile_encrypt_control(&self.file_key, &dfile_packet(6, 0, trans_id, &raw)?)?;
                    write_all_flush(writer, &done_pkt).await?;
                }
                self.done_sent = true;
            }
        }
        Ok(false)
    }
}

pub async fn receive_session<F, Fut>(
    ctrl: TcpStream,
    peer_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    identity: &Identity,
    display_name: &str,
    dest_dir: &Path,
    approve: F,
) -> Result<ReceiveResult>
where
    F: FnOnce(ReceiveOffer) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    receive_session_inner(ctrl, peer_ip, local_ip, identity, display_name, dest_dir, false, approve).await
}

pub(crate) async fn receive_session_inner<F, Fut>(
    mut ctrl: TcpStream,
    peer_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    identity: &Identity,
    display_name: &str,
    dest_dir: &Path,
    initiate_meta: bool,
    approve: F,
) -> Result<ReceiveResult>
where
    F: FnOnce(ReceiveOffer) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let hs = perform_handshake(&mut ctrl, identity).await?;
    let peer_fp = hs.offer.peer_fingerprint.clone();
    let expected_count = hs.offer.file_count;
    let expected_total = hs.offer.total_bytes;

    if !approve(hs.offer).await {
        let rej = encode_tlv(1, &encode_tlv(1, b"user_reject"));
        let _ = write_all_flush(
            &mut ctrl,
            &encrypted_control_frame(&identity.device_hash, &hs.session_key, &rej, 5)?,
        )
        .await;
        return Ok(ReceiveResult {
            peer_fingerprint: peer_fp,
            files: Vec::new(),
            total_bytes: expected_total,
            accepted: false,
        });
    }

    let confirm = encode_tlv(1, &encode_tlv(1, b"user_confirm"));
    write_all_flush(
        &mut ctrl,
        &encrypted_control_frame(&identity.device_hash, &hs.session_key, &confirm, 0)?,
    )
    .await?;

struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

enum ByteReaderMsg {
    Handshake(Result<Vec<u8>>),
    Data(Result<ByteReadResult>),
}

    std::fs::create_dir_all(dest_dir)?;
    let staging = tempfile::Builder::new()
        .prefix(".lindrop-huawei-")
        .tempdir_in(dest_dir)?;

    let mut tasks = AbortOnDrop(Vec::new());
    let (mut ctrl_read, mut ctrl_write) = ctrl.into_split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Result<Vec<u8>>>(16);
    tasks.0.push(tokio::spawn(async move {
        loop {
            match read_frame(&mut ctrl_read, Duration::from_secs(60)).await {
                Err(e) if e.to_string().contains("timeout") => continue,
                res => {
                    let is_err = res.is_err();
                    if ctrl_tx.send(res).await.is_err() || is_err {
                        break;
                    }
                }
            }
        }
    }));

    let mut byte_listener: Option<TcpListener> = None;
    let mut byte_write: Option<OwnedWriteHalf> = None;
    let mut byte_rx: Option<mpsc::Receiver<ByteReaderMsg>> = None;
    let mut byte_key_tx: Option<oneshot::Sender<[u8; 32]>> = None;
    let mut byte_key: Option<[u8; 32]> = None;

    let mut file_listener: Option<TcpListener> = None;
    let mut file_write: Option<OwnedWriteHalf> = None;
    let mut file_rx: Option<mpsc::Receiver<Result<(DFileHeader, Vec<u8>)>>> = None;
    let mut file_key: Option<[u8; 32]> = None;
    let mut dfile: Option<DFileBatchReceiver> = None;

    let mut preview_ack_sent = false;
    let mut meta_started = false;
    let mut meta_payload = Vec::new();
    let mut deadline = Instant::now() + Duration::from_secs(90);

    loop {
        let has_file_listener = file_listener.is_some() && file_rx.is_none();
        let has_byte_listener = byte_listener.is_some() && byte_rx.is_none();
        let has_file_rx = file_rx.is_some();
        let has_byte_rx = byte_rx.is_some();

        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                bail!("Huawei receive channel deadline exceeded");
            }
            res = async { file_listener.as_ref().unwrap().accept().await }, if has_file_listener => {
                let (stream, addr) = res?;
                if addr.ip() != std::net::IpAddr::V4(peer_ip) {
                    bail!("incoming file peer differs from selected phone");
                }
                let fk = file_key.context("missing file key")?;
                dfile = Some(DFileBatchReceiver::new(
                    expected_count,
                    expected_total,
                    fk,
                    staging.path().to_path_buf(),
                    dest_dir.to_path_buf(),
                )?);
                let (mut fread, fwrite) = stream.into_split();
                let (ftx, frx) = mpsc::channel(32);
                tasks.0.push(tokio::spawn(async move {
                    loop {
                        let res = read_dfile_frame(&mut fread, Duration::from_secs(90)).await;
                        let is_err = res.is_err();
                        if ftx.send(res).await.is_err() || is_err {
                            break;
                        }
                    }
                }));
                file_write = Some(fwrite);
                file_rx = Some(frx);
                file_listener = None;
            }
            res = async { byte_listener.as_ref().unwrap().accept().await }, if has_byte_listener => {
                let (stream, addr) = res?;
                if addr.ip() != std::net::IpAddr::V4(peer_ip) {
                    bail!("incoming byte peer differs from selected phone");
                }
                let (mut bread, bwrite) = stream.into_split();
                let (btx, brx) = mpsc::channel(8);
                let (ktx, krx) = oneshot::channel::<[u8; 32]>();
                tasks.0.push(tokio::spawn(async move {
                    let first = read_frame(&mut bread, Duration::from_secs(10)).await;
                    let ok = first.is_ok();
                    if btx.send(ByteReaderMsg::Handshake(first)).await.is_err() || !ok {
                        return;
                    }
                    let Ok(bk) = krx.await else { return };
                    loop {
                        match read_bytes_frame(&mut bread, &bk, Duration::from_secs(60)).await {
                            Err(e) if e.to_string().contains("timeout") => continue,
                            res => {
                                let stop = matches!(res, Ok(ByteReadResult::Eof) | Err(_));
                                if btx.send(ByteReaderMsg::Data(res)).await.is_err() || stop {
                                    break;
                                }
                            }
                        }
                    }
                }));
                byte_write = Some(bwrite);
                byte_rx = Some(brx);
                byte_key_tx = Some(ktx);
                byte_listener = None;
            }
            msg = async { file_rx.as_mut().unwrap().recv().await }, if has_file_rx => {
                let (hdr, payload) = msg.context("file channel closed unexpectedly")??;
                let fw = file_write.as_mut().context("missing file writer")?;
                let finished = dfile
                    .as_mut()
                    .context("missing dfile receiver")?
                    .process_frame(fw, hdr, payload, preview_ack_sent)
                    .await?;
                if finished {
                    let rx = dfile.take().unwrap();
                    let _ = rx.received_bytes();
                    return Ok(ReceiveResult {
                        peer_fingerprint: peer_fp,
                        files: rx.saved_files,
                        total_bytes: expected_total,
                        accepted: true,
                    });
                }
                deadline = Instant::now() + Duration::from_secs(90);
            }
            msg = async { byte_rx.as_mut().unwrap().recv().await }, if has_byte_rx => {
                let Some(ev) = msg else {
                    if !preview_ack_sent {
                        bail!("byte channel closed before preview");
                    }
                    byte_rx = None;
                    byte_write = None;
                    byte_key = None;
                    continue;
                };
                match ev {
                    ByteReaderMsg::Handshake(raw_res) => {
                        let raw = raw_res?;
                        let wrapped = pack_frame(21, 0, 0, &raw);
                        let (ihdr, plain) = decode_channel_frame(&wrapped, &hs.session_key)?;
                        let val: Value = serde_json::from_slice(trim_nul(&plain))?;
                        if ihdr.magic != MAGIC
                            || ihdr.module != 6
                            || !matches!(ihdr.flags, 0x90 | 0x94)
                            || val.get("CODE").and_then(Value::as_i64) != Some(1)
                            || val.get("BUS_NAME").and_then(Value::as_str) != Some("IShareReceiverBytesSession")
                        {
                            bail!("unsupported byte channel handshake");
                        }
                        let bk = decode_b64_key(&val)?;
                        let mut resp = serde_json::json!({
                            "CODE": 1, "API_VERSION": 2, "MTU_SIZE": PREVIEW_MTU,
                            "DEVICE_ID": identity.node_id, "PKG_NAME": "ohos.InterConnection.iShare",
                            "TRANS_CAPABILITY": 0, "AUTH_STATE": ""
                        }).to_string().into_bytes();
                        resp.push(0);
                        let ack = channel_frame(
                            &hs.session_key,
                            FrameHeader { magic: ihdr.magic, module: 6, sequence: ihdr.sequence, flags: ihdr.flags | 1, length: 0 },
                            &resp,
                            0,
                        )?;
                        let bw = byte_write.as_mut().context("missing byte writer")?;
                        write_all_flush(bw, &ack[24..]).await?;
                        byte_key = Some(bk);
                        if let Some(tx) = byte_key_tx.take() {
                            let _ = tx.send(bk);
                        }
                    }
                    ByteReaderMsg::Data(res) => match res? {
                        ByteReadResult::Eof => {
                            if !preview_ack_sent {
                                bail!("byte channel closed before preview");
                            }
                            byte_rx = None;
                            byte_write = None;
                            byte_key = None;
                        }
                        ByteReadResult::Frame { plain, .. } => {
                            let bk = byte_key.context("missing byte key")?;
                            let wrapped = pack_frame(9, 0, 0, &plain);
                            let body = decrypt_control_frame(&wrapped, &hs.session_key)?;
                            let bw = byte_write.as_mut().context("missing byte writer")?;
                            for (tag, val) in decode_tlvs(&body)? {
                                match tag {
                                    8 => {
                                        if !preview_ack_sent {
                                            let ack_tlv = encode_tlv(1, &encode_tlv(8, b"previewOK"));
                                            let inner = encrypted_control_frame(&identity.device_hash, &hs.session_key, &ack_tlv, 0)?;
                                            let framed = bytes_frame(&bk, &inner[24..], 0)?;
                                            write_all_flush(bw, &framed).await?;
                                            preview_ack_sent = true;
                                        }
                                    }
                                    1 => {
                                        let fields: HashMap<usize, &[u8]> = decode_tlvs(val)?.into_iter().collect();
                                        if fields.values().any(|&v| matches!(v, b"senderCancel" | b"receiverCancel" | b"user_reject")) {
                                            let ack_tlv = encode_tlv(1, &encode_tlv(3, b"senderCancelACK"));
                                            if let Ok(inner) = encrypted_control_frame(&identity.device_hash, &hs.session_key, &ack_tlv, 0)
                                                && let Ok(framed) = bytes_frame(&bk, &inner[24..], 0)
                                            {
                                                let _ = write_all_flush(bw, &framed).await;
                                            }
                                            bail!("对方已取消传输");
                                        }
                                        // Tag 15 avatar / informational byte-channel frames are safely ignored.
                                    }
                                    _ => {}
                                }
                            }
                        }
                    },
                }
                deadline = Instant::now() + Duration::from_secs(90);
            }
            ctrl_msg = ctrl_rx.recv() => {
                let raw = ctrl_msg.context("control channel closed")??;
                deadline = Instant::now() + Duration::from_secs(90);
                let hdr = FrameHeader::unpack(&raw)?;
                if hdr.module == 9 {
                    let body = decrypt_control_frame(&raw, &hs.session_key)?;
                    for (tag, val) in decode_tlvs(&body)? {
                        let fields: HashMap<usize, &[u8]> = decode_tlvs(val)?.into_iter().collect();
                        match tag {
                            4 => {
                                let mut resp_body = Vec::new();
                                resp_body.extend_from_slice(&encode_tlv(1, b""));
                                resp_body.extend_from_slice(&encode_tlv(2, b""));
                                resp_body.extend_from_slice(&encode_tlv(3, b"true"));
                                resp_body.extend_from_slice(&encode_tlv(4, local_ip.to_string().as_bytes()));
                                let pkt = encrypted_control_frame(&identity.device_hash, &hs.session_key, &encode_tlv(5, &resp_body), 0)?;
                                write_all_flush(&mut ctrl_write, &pkt).await?;
                            }
                            10 => {
                                if fields.get(&1).copied() != Some(peer_ip.to_string().as_bytes()) {
                                    bail!("logical peer IP mismatch");
                                }
                                let lc = encode_tlv(10, &encode_tlv(1, local_ip.to_string().as_bytes()));
                                let pkt = encrypted_control_frame(&identity.device_hash, &hs.session_key, &lc, 0)?;
                                write_all_flush(&mut ctrl_write, &pkt).await?;
                                let mut m = serde_json::json!({
                                    "DEVICE_NAME": display_name,
                                    "DEVICE_TYPE_ID": 12,
                                    "META_NODE_ID": identity.node_id,
                                    "FLAG": 100
                                }).to_string().into_bytes();
                                m.push(0);
                                meta_payload = m;
                                meta_started = true;
                                if initiate_meta {
                                    let m_pkt = channel_frame(
                                        &hs.session_key,
                                        FrameHeader { magic: META_INFO, module: 5, sequence: 0, flags: 0, length: 0 },
                                        &meta_payload,
                                        0,
                                    )?;
                                    write_all_flush(&mut ctrl_write, &m_pkt).await?;
                                }
                            }
                            1 => {
                                if fields.values().any(|&v| matches!(v, b"senderCancel" | b"receiverCancel" | b"user_reject")) {
                                    if fields.values().any(|&v| v == b"senderCancel") {
                                        let ack = encode_tlv(1, &encode_tlv(3, b"senderCancelACK"));
                                        if let Ok(pkt) = encrypted_control_frame(&identity.device_hash, &hs.session_key, &ack, 0) {
                                            let _ = write_all_flush(&mut ctrl_write, &pkt).await;
                                        }
                                    }
                                    bail!("对方已取消传输");
                                }
                                // Ignore non-fatal command 1 fields such as avatar (tag 15) or next_recv
                            }
                            _ => bail!("unsupported post-offer command tag {tag}"),
                        }
                    }
                } else {
                    let (ihdr, plain) = decode_channel_frame(&raw, &hs.session_key)?;
                    if ihdr.magic == META_INFO {
                        if !meta_started {
                            bail!("unexpected META_INFO ordering");
                        }
                        if !initiate_meta {
                            let m_pkt = channel_frame(&hs.session_key, FrameHeader { magic: META_INFO, module: 5, sequence: 0, flags: 0, length: 0 }, &meta_payload, 0)?;
                            write_all_flush(&mut ctrl_write, &m_pkt).await?;
                        }
                        let a_pkt = channel_frame(&hs.session_key, FrameHeader { magic: META_ACK, module: 5, sequence: ihdr.sequence, flags: 0, length: 0 }, META_ACK_TEXT, 0)?;
                        write_all_flush(&mut ctrl_write, &a_pkt).await?;
                    } else if ihdr.magic == META_ACK && plain == META_ACK_TEXT {
                        // Peer acknowledged metadata
                    } else if ihdr.magic == 0xFFFF_0004 && ihdr.module == 16 && ihdr.flags == 0 {
                        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0))).await?;
                        let port = listener.local_addr()?.port();
                        byte_listener = Some(listener);
                        let mut v = serde_json::json!({ "CODE": 3, "P2P_IP": local_ip.to_string(), "P2P_PORT": port, "PROTOCOL_TYPE": 4 }).to_string().into_bytes();
                        v.push(0);
                        let resp = channel_frame(&hs.session_key, FrameHeader { magic: ihdr.magic, module: 16, sequence: ihdr.sequence, flags: 1, length: 0 }, &v, 0)?;
                        write_all_flush(&mut ctrl_write, &resp).await?;
                    } else if ihdr.magic == 0xFFFF_0004 && ihdr.module == 17 && ihdr.flags == 0 {
                        let val: Value = serde_json::from_slice(trim_nul(&plain))?;
                        if val.get("CODE").and_then(Value::as_i64) != Some(1538)
                            || val.get("BUS_NAME").and_then(Value::as_str) != Some("IShareReceiverFileSession")
                        {
                            bail!("unsupported file endpoint request");
                        }
                        file_key = Some(decode_b64_key(&val)?);
                        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0))).await?;
                        let port = listener.local_addr()?.port();
                        file_listener = Some(listener);
                        let mut v = serde_json::json!({
                            "MY_CHANNEL_ID": 1, "P2P_PORT": port, "MY_IP": local_ip.to_string(),
                            "CODE": 1538, "STREAM_TYPE": 255, "PKG_NAME": "ohos.InterConnection.iShare",
                            "BUSINESS_TYPE": 3, "API_VERSION": 0, "TRANS_CAPABILITY": 0, "UDP_CHANNEL_CAPABILITY": 0
                        }).to_string().into_bytes();
                        v.push(0);
                        let resp = channel_frame(&hs.session_key, FrameHeader { magic: ihdr.magic, module: 17, sequence: ihdr.sequence, flags: 1, length: 0 }, &v, 0)?;
                        write_all_flush(&mut ctrl_write, &resp).await?;
                    } else {
                        bail!("unsupported receive channel frame ({:#x}, mod={})", ihdr.magic, ihdr.module);
                    }
                }
            }
        }
    }
}
