// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Huawei Share LAN sender: RSA/AES-GCM handshake, preview, and DFile batch streaming.

use crate::fs_safe::safe_filename_key;
use crate::protocol::huawei::crypto::{
    ByteReadResult, DFILE_CHUNK_SIZE, FrameHeader, Identity, MAGIC, META_ACK, META_ACK_TEXT,
    META_INFO, aes256_gcm_decrypt_flex, bytes_frame, channel_frame, decode_channel_frame,
    decode_tlvs, decrypt_control_frame, dfile_data_chunk, dfile_decrypt_control,
    dfile_encrypt_control, dfile_packet, dfile_settings, encode_tlv, encrypted_control_frame,
    envelope_plaintext_frame, envelope_rsa_frame, pack_frame, read_bytes_frame, read_dfile_frame,
    read_frame, read_varint, unpack_envelope, unwrap_tlv,
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use pkcs8::DecodePublicKey;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPublicKey};
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const PHOTO_EXTS: &[&str] = &[
    ".jpg", ".jpeg", ".jpe", ".png", ".heic", ".heif", ".avif", ".webp", ".gif", ".bmp", ".tif", ".tiff",
];

pub struct SendEntry {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

pub struct SendBatch {
    pub entries: Vec<SendEntry>,
    pub total_bytes: u64,
}

impl SendBatch {
    pub fn from_paths(paths: &[PathBuf]) -> Result<Self> {
        if paths.is_empty() || paths.len() > u16::MAX as usize {
            bail!("file count out of DFile range");
        }
        let mut seen = HashSet::new();
        let mut entries = Vec::with_capacity(paths.len());
        let mut total_bytes = 0u64;
        for p in paths {
            let meta = fs::symlink_metadata(p).with_context(|| format!("stat {}", p.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!("only regular files are supported: {}", p.display());
            }
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .context("non-UTF-8 filename")?
                .to_string();
            let key = safe_filename_key(&name)?;
            if !seen.insert(key) {
                bail!("duplicate filename in batch: {name}");
            }
            let size = meta.len();
            total_bytes = total_bytes.checked_add(size).context("batch size overflow")?;
            entries.push(SendEntry {
                path: p.clone(),
                name,
                size,
            });
        }
        Ok(Self { entries, total_bytes })
    }
}

pub struct SendResult {
    pub count: usize,
    pub total_bytes: u64,
}

async fn write_all_flush(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

fn trim_nul(data: &[u8]) -> &[u8] {
    data.strip_suffix(&[0]).unwrap_or(data)
}

fn extension_summary(entries: &[SendEntry]) -> String {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        let ext = Path::new(&e.name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        *counts.entry(ext).or_insert(0) += 1;
    }
    serde_json::to_string(&counts).unwrap_or_else(|_| "{}".into())
}

fn is_all_photos(entries: &[SendEntry]) -> bool {
    entries.iter().all(|e| {
        Path::new(&e.name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| PHOTO_EXTS.contains(&format!(".{}", s.to_ascii_lowercase()).as_str()))
            .unwrap_or(false)
    })
}

fn build_offer(batch: &SendBatch, display_name: &str) -> Vec<u8> {
    let send_type = if is_all_photos(&batch.entries) { "1" } else { "3" };
    let count_s = batch.entries.len().to_string();
    let size_s = batch.total_bytes.to_string();
    let ext_s = extension_summary(&batch.entries);
    let mut inner = Vec::new();
    for (tag, val) in [
        (1, send_type),
        (2, display_name),
        (3, count_s.as_str()),
        (4, size_s.as_str()),
        (5, "0"),
        (6, count_s.as_str()),
        (7, ext_s.as_str()),
        (16, "0"),
    ] {
        inner.extend_from_slice(&encode_tlv(tag, val.as_bytes()));
    }
    encode_tlv(7, &inner)
}

fn build_file_preview(batch: &SendBatch) -> Vec<u8> {
    let names: Vec<&str> = batch.entries.iter().map(|e| e.name.as_str()).collect();
    let joined = names.join("|");
    let n = names.len();
    let meta = serde_json::json!({
        "date_added": vec![-1; n],
        "date_taken": vec![-1; n],
        "detail_time": vec![""; n],
    })
    .to_string();
    let mut inner = encode_tlv(11, joined.as_bytes());
    inner.extend_from_slice(&encode_tlv(13, meta.as_bytes()));
    encode_tlv(8, &inner)
}

async fn perform_send_handshake(stream: &mut TcpStream, identity: &Identity) -> Result<[u8; 32]> {
    let mut opening = serde_json::json!({
        "CODE": 4,
        "DEVICE_ID": identity.send_identity,
        "PEER_NETWORK_ID": identity.send_identity,
        "PKG_NAME": "ohos.InterConnection.iShare",
        "SRC_BUS_NAME": "IShareEcologyAuthSession",
        "DST_BUS_NAME": "IShareEcologyAuthSession",
        "REQ_ID": "0",
        "API_VERSION": 2,
        "MTU_SIZE": 39968,
        "ROUTE_TYPE": 2
    })
    .to_string()
    .into_bytes();
    opening.push(0);
    write_all_flush(stream, &pack_frame(8, 1, 0, &opening)).await?;

    let reply = read_frame(stream, Duration::from_secs(6)).await?;
    let hdr = FrameHeader::unpack(&reply)?;
    if hdr.module != 8 || hdr.flags != 1 {
        bail!("auth channel opening failed");
    }

    // Capabilities
    let mut cap_fields = Vec::new();
    cap_fields.extend_from_slice(&encode_tlv(1, b"1"));
    cap_fields.extend_from_slice(&encode_tlv(2, b"1.0.0"));
    cap_fields.extend_from_slice(&encode_tlv(3, b"14.0"));
    cap_fields.extend_from_slice(&encode_tlv(4, std::env::consts::ARCH.as_bytes()));
    let cap_body = encode_tlv(2, &cap_fields);
    write_all_flush(stream, &envelope_plaintext_frame(&identity.device_hash, &cap_body, 2)).await?;

    let cap_reply = read_frame(stream, Duration::from_secs(6)).await?;
    let (cap_mode, _, cap_payload) = unpack_envelope(&cap_reply)?;
    if cap_mode != 0 {
        bail!("unexpected capability reply mode");
    }
    let cap_t3 = unwrap_tlv(cap_payload, 3)?;
    let (tag, off) = read_varint(cap_t3, 0)?;
    let (size, off) = read_varint(cap_t3, off)?;
    if tag != 1 || off + size > cap_t3.len() {
        bail!("unsupported peer secure version");
    }
    let ver_str = std::str::from_utf8(&cap_t3[off..off + size]).unwrap_or("0");
    let secure_ver: u64 = ver_str.parse().unwrap_or(0) & 1;

    // Public key exchange
    let pk_body = encode_tlv(6, &encode_tlv(1, &identity.public_der));
    write_all_flush(stream, &envelope_plaintext_frame(&identity.device_hash, &pk_body, 3)).await?;
    let pk_reply = read_frame(stream, Duration::from_secs(15)).await?;
    let (pk_mode, _, pk_payload) = unpack_envelope(&pk_reply)?;
    if pk_mode != 0 {
        bail!("expected plaintext peer public key");
    }
    let peer_der = unwrap_tlv(unwrap_tlv(pk_payload, 6)?, 2)?;
    let peer_pub = RsaPublicKey::from_public_key_der(peer_der).context("parse peer RSA public key")?;
    if peer_pub.size() != 256 {
        bail!("unexpected peer RSA key size");
    }

    // Challenge -> session key
    let mut nonce = [0u8; 16];
    let mut temp_key = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    OsRng.fill_bytes(&mut temp_key);
    let mut ch_inner = Vec::with_capacity(48);
    ch_inner.extend_from_slice(&nonce);
    ch_inner.extend_from_slice(&temp_key);
    let ch_plain = encode_tlv(6, &encode_tlv(3, &ch_inner));
    let ch_ct = {
        let mut rng = rand::rngs::OsRng;
        if secure_ver == 1 {
            peer_pub.encrypt(&mut rng, Oaep::new_with_mgf_hash::<Sha256, Sha1>(), &ch_plain)?
        } else {
            peer_pub.encrypt(&mut rng, Oaep::new::<Sha256>(), &ch_plain)?
        }
    };
    write_all_flush(stream, &envelope_rsa_frame(&identity.device_hash, &ch_ct, 4)).await?;

    let resp = read_frame(stream, Duration::from_secs(8)).await?;
    let (rmode, _, rct) = unpack_envelope(&resp)?;
    if rmode != 3 {
        bail!("expected RSA challenge response");
    }
    let dec = if secure_ver == 1 {
        identity.private_key.decrypt(Oaep::new_with_mgf_hash::<Sha256, Sha1>(), rct)?
    } else {
        identity.private_key.decrypt(Oaep::new::<Sha256>(), rct)?
    };
    let enc_sk = unwrap_tlv(unwrap_tlv(&dec, 6)?, 4)?;
    let sk_vec = aes256_gcm_decrypt_flex(&temp_key, &nonce, enc_sk)?;
    if sk_vec.len() != 32 {
        bail!("unexpected session key length");
    }
    Ok(sk_vec.try_into().unwrap())
}

async fn send_file_preview(
    byte_stream: &mut TcpStream,
    identity: &Identity,
    session_key: &[u8; 32],
    byte_key: &[u8; 32],
    batch: &SendBatch,
) -> Result<()> {
    let preview = build_file_preview(batch);
    let inner = encrypted_control_frame(&identity.device_hash, session_key, &preview, 0)?;
    let pkt = bytes_frame(byte_key, &inner[24..], 0)?;
    write_all_flush(byte_stream, &pkt).await?;

    for _ in 0..4 {
        let ByteReadResult::Frame { plain, .. } =
            read_bytes_frame(byte_stream, byte_key, Duration::from_secs(8)).await?
        else {
            bail!("byte channel closed while awaiting previewOK");
        };
        let body = decrypt_control_frame(&pack_frame(9, 0, 0, &plain), session_key)?;
        let cmds = decode_tlvs(&body)?;
        if cmds.len() == 1 && cmds[0].0 == 1 {
            let fields = decode_tlvs(cmds[0].1)?;
            if fields == [(8, b"previewOK".as_slice())] {
                return Ok(());
            }
            if fields.len() == 1 && fields[0].0 == 15 && fields[0].1.len() <= 65536 {
                continue; // Optional avatar notification before previewOK
            }
        }
        bail!("file preview was not acknowledged");
    }
    bail!("file preview acknowledgement limit exceeded")
}

async fn send_dfile_batch(file_stream: &mut TcpStream, file_key: &[u8; 32], batch: &SendBatch) -> Result<()> {
    // Build & send encrypted DFile header frames (chunked to <= 1400 bytes per frame)
    let count_u16 = batch.entries.len() as u16;
    let mut payload = Vec::from(count_u16.to_be_bytes());
    for (idx, entry) in batch.entries.iter().enumerate() {
        let fid = (idx + 1) as u16;
        let name_bytes = entry.name.as_bytes();
        let unit_len = 12 + name_bytes.len();
        if payload.len() + unit_len > 1400 {
            let pkt = dfile_encrypt_control(file_key, &dfile_packet(1, 0, 1, &payload)?)?;
            write_all_flush(file_stream, &pkt).await?;
            payload = Vec::from(count_u16.to_be_bytes());
        }
        payload.extend_from_slice(&fid.to_be_bytes());
        payload.extend_from_slice(&entry.size.to_be_bytes());
        payload.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        payload.extend_from_slice(name_bytes);
    }
    let pkt = dfile_encrypt_control(file_key, &dfile_packet(1, 0, 1, &payload)?)?;
    write_all_flush(file_stream, &pkt).await?;

    let mut sent: HashSet<u16> = HashSet::new();
    let mut done: HashSet<u16> = HashSet::new();

    loop {
        let (hdr, raw_payload) = read_dfile_frame(file_stream, Duration::from_secs(60)).await?;
        if hdr.kind == 11 {
            continue;
        }
        if !matches!(hdr.kind, 2 | 3 | 5 | 6 | 9) || hdr.session != 0 || hdr.transaction != 1 || hdr.flags != 0 {
            bail!("unexpected batch control frame kind={}", hdr.kind);
        }
        let dec = dfile_decrypt_control(file_key, hdr, &raw_payload)?;
        match hdr.kind {
            9 => bail!("peer reset batch transfer"),
            5 => continue,
            2 | 3 => {
                if dec.is_empty() || dec.len() % 2 != 0 {
                    bail!("invalid file ID list");
                }
                for chunk in dec.chunks_exact(2) {
                    let fid = u16::from_be_bytes([chunk[0], chunk[1]]);
                    if fid == 0 || (fid as usize) > batch.entries.len() || sent.contains(&fid) {
                        continue;
                    }
                    let entry = &batch.entries[(fid - 1) as usize];
                    let mut f = File::open(&entry.path)?;
                    let mut buf = [0u8; DFILE_CHUNK_SIZE];
                    let mut offset = 0u64;
                    let mut seq = 0u32;
                    while offset < entry.size {
                        let to_read = (entry.size - offset).min(DFILE_CHUNK_SIZE as u64) as usize;
                        f.read_exact(&mut buf[..to_read])?;
                        offset += to_read as u64;
                        let flag = if offset == entry.size { 3 } else if seq == 0 { 0 } else { 1 };
                        let frame = dfile_data_chunk(file_key, &buf[..to_read], seq, flag, fid)?;
                        file_stream.write_all(&frame).await?;
                        seq += 1;
                    }
                    file_stream.flush().await?;
                    sent.insert(fid);
                }
            }
            6 => {
                if dec.is_empty() || dec.len() % 2 != 0 {
                    bail!("invalid DONE file ID list");
                }
                for chunk in dec.chunks_exact(2) {
                    let fid = u16::from_be_bytes([chunk[0], chunk[1]]);
                    if fid == 0 || (fid as usize) > batch.entries.len() || !sent.contains(&fid) {
                        bail!("peer reported DONE for invalid or unsent file ID {fid}");
                    }
                    done.insert(fid);
                }
                if done.len() == batch.entries.len() {
                    let ack = dfile_encrypt_control(file_key, &dfile_packet(7, 0, 1, b"")?)?;
                    write_all_flush(file_stream, &ack).await?;
                    return Ok(());
                }
            }
            _ => {}
        }
    }
}

pub async fn send_files(
    peer_ip: Ipv4Addr,
    peer_port: u16,
    local_ip: Ipv4Addr,
    identity: &Identity,
    display_name: &str,
    paths: &[PathBuf],
) -> Result<SendResult> {
    let batch = SendBatch::from_paths(paths)?;
    let addr = SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port));
    let mut ctrl = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
        .await
        .context("connect peer timeout")??;

    let session_key = perform_send_handshake(&mut ctrl, identity).await?;
    let offer_pkt = encrypted_control_frame(&identity.device_hash, &session_key, &build_offer(&batch, display_name), 5)?;
    write_all_flush(&mut ctrl, &offer_pkt).await?;

    let mut sequence = 6u64;
    let mut byte_stream: Option<TcpStream> = None;
    let mut byte_key = [0u8; 32];
    let mut file_key = [0u8; 32];
    let deadline = Instant::now() + Duration::from_secs(60);

    while Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(Instant::now());
        let raw = read_frame(&mut ctrl, remain).await?;
        let hdr = FrameHeader::unpack(&raw)?;
        if hdr.module == 9 {
            let body = decrypt_control_frame(&raw, &session_key)?;
            let cmds = decode_tlvs(&body)?;
            for (tag, val) in &cmds {
                let fields: HashMap<usize, &[u8]> = decode_tlvs(val)?.into_iter().collect();
                if *tag == 1 {
                    if fields.values().any(|&v| v == b"user_reject" || v == b"receiverCancel") {
                        bail!("对方拒绝或取消了文件接收（首次传输请将手机华为分享设为「所有人可见」）");
                    }
                    if fields.get(&1).copied() == Some(b"user_confirm") {
                        let mut net_req = Vec::new();
                        net_req.extend_from_slice(&encode_tlv(1, b""));
                        net_req.extend_from_slice(&encode_tlv(2, b""));
                        net_req.extend_from_slice(&encode_tlv(3, b""));
                        net_req.extend_from_slice(&encode_tlv(4, local_ip.to_string().as_bytes()));
                        let pkt = encrypted_control_frame(&identity.device_hash, &session_key, &encode_tlv(4, &net_req), sequence)?;
                        sequence += 1;
                        write_all_flush(&mut ctrl, &pkt).await?;
                    }
                } else if *tag == 5 {
                    let lc = encode_tlv(10, &encode_tlv(1, local_ip.to_string().as_bytes()));
                    let pkt = encrypted_control_frame(&identity.device_hash, &session_key, &lc, sequence)?;
                    sequence += 1;
                    write_all_flush(&mut ctrl, &pkt).await?;
                }
            }
            continue;
        }

        let (ihdr, plain) = decode_channel_frame(&raw, &session_key)?;
        if ihdr.magic == META_INFO {
            let reply = serde_json::json!({
                "DEVICE_NAME": display_name,
                "DEVICE_TYPE_ID": 12,
                "META_NODE_ID": identity.node_id,
                "FLAG": 100
            })
            .to_string()
            .into_bytes();
            let pkt = channel_frame(&session_key, ihdr, &reply, sequence)?;
            sequence += 1;
            write_all_flush(&mut ctrl, &pkt).await?;
        } else if ihdr.magic == META_ACK && plain == META_ACK_TEXT {
            let pkt = channel_frame(&session_key, ihdr, META_ACK_TEXT, sequence)?;
            sequence += 1;
            write_all_flush(&mut ctrl, &pkt).await?;

            let ephemeral = std::net::TcpListener::bind(SocketAddrV4::new(local_ip, 0))?.local_addr()?.port();
            let mut verify = serde_json::json!({
                "CODE": 3, "P2P_IP": local_ip.to_string(), "P2P_PORT": ephemeral, "PROTOCOL_TYPE": 4
            }).to_string().into_bytes();
            verify.push(0);
            let vhdr = FrameHeader { magic: 0xFFFF_0004, module: 16, sequence: OsRng.r#gen(), flags: 0, length: 0 };
            let vpkt = channel_frame(&session_key, vhdr, &verify, sequence)?;
            sequence += 1;
            write_all_flush(&mut ctrl, &vpkt).await?;
        } else if ihdr.magic == 0xFFFF_0004 && ihdr.module == 16 && ihdr.flags == 1 {
            let val: Value = serde_json::from_slice(trim_nul(&plain))?;
            let raw_bport = val.get("P2P_PORT").and_then(Value::as_u64).context("missing byte P2P_PORT")?;
            let bport = u16::try_from(raw_bport).ok().filter(|&p| p > 0).context("invalid byte P2P_PORT")?;
            let mut bs = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(SocketAddrV4::new(peer_ip, bport)))
                .await
                .context("connect byte channel timeout")??;
            OsRng.fill_bytes(&mut byte_key);
            let mut hs_json = serde_json::json!({
                "CODE": 1, "API_VERSION": 2, "BUS_NAME": "IShareReceiverBytesSession",
                "CLIENT_BUS_NAME": "IShareSenderBytesSession", "PKG_NAME": "ohos.InterConnection.iShare",
                "MTU_SIZE": 4194304, "TRANS_CAPABILITY": 0, "ROUTE_TYPE": 2,
                "DEVICE_ID": identity.send_identity, "BUSINESS_TYPE": 1, "TRANS_FLAGS": 2,
                "SESSION_KEY": base64::engine::general_purpose::STANDARD.encode(byte_key)
            }).to_string().into_bytes();
            hs_json.push(0);
            let bhdr = FrameHeader { magic: MAGIC, module: 6, sequence: OsRng.r#gen(), flags: 0x94, length: 0 };
            let bpkt = channel_frame(&session_key, bhdr, &hs_json, 0)?;
            write_all_flush(&mut bs, &bpkt[24..]).await?;
            let breply = read_frame(&mut bs, Duration::from_secs(6)).await?;
            let (brhdr, _) = decode_channel_frame(&pack_frame(21, 0, 0, &breply), &session_key)?;
            if brhdr.module != 6 || brhdr.flags != 0x95 {
                bail!("byte handshake rejected");
            }
            byte_stream = Some(bs);

            OsRng.fill_bytes(&mut file_key);
            let mut fhs = serde_json::json!({
                "MY_CHANNEL_ID": 1, "MY_IP": local_ip.to_string(), "DEVICE_ID": identity.send_identity,
                "CODE": 1538, "API_VERSION": 2, "BUSINESS_TYPE": 3, "STREAM_TYPE": 255,
                "CHANNEL_TYPE": 1, "UDP_CONN_TYPE": 1, "BUS_NAME": "IShareReceiverFileSession",
                "CLIENT_BUS_NAME": "IShareSenderFileSession", "PKG_NAME": "ohos.InterConnection.iShare",
                "TRANS_CAPABILITY": 0, "SESSION_KEY": base64::engine::general_purpose::STANDARD.encode(file_key)
            }).to_string().into_bytes();
            fhs.push(0);
            let fhdr = FrameHeader { magic: 0xFFFF_0004, module: 17, sequence: OsRng.r#gen(), flags: 0, length: 0 };
            let fpkt = channel_frame(&session_key, fhdr, &fhs, sequence)?;
            sequence += 1;
            write_all_flush(&mut ctrl, &fpkt).await?;
        } else if ihdr.magic == 0xFFFF_0004 && ihdr.module == 17 && ihdr.flags == 1 {
            let val: Value = serde_json::from_slice(trim_nul(&plain))?;
            let raw_fport = val.get("P2P_PORT").and_then(Value::as_u64).context("missing file P2P_PORT")?;
            let fport = u16::try_from(raw_fport).ok().filter(|&p| p > 0).context("invalid file P2P_PORT")?;
            let mut fs = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(SocketAddrV4::new(peer_ip, fport)))
                .await
                .context("connect file channel timeout")??;
            write_all_flush(&mut fs, &dfile_settings(true)).await?;
            let (shdr, spayload) = read_dfile_frame(&mut fs, Duration::from_secs(6)).await?;
            if shdr.kind != 8 || spayload.len() < 100 || spayload[91] != 1 {
                bail!("unsupported peer DFile settings");
            }
            let bs = byte_stream.as_mut().context("missing byte channel")?;
            send_file_preview(bs, identity, &session_key, &byte_key, &batch).await?;
            send_dfile_batch(&mut fs, &file_key, &batch).await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            return Ok(SendResult {
                count: batch.entries.len(),
                total_bytes: batch.total_bytes,
            });
        }
    }
    bail!("Huawei send timed out waiting for peer confirmation")
}
