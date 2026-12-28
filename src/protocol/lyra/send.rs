// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Xiaomi Share (Lyra) LAN sender: P-256 ECDH session, Express proxy, and parallel TCP streaming.
//!
//! Ported from GPL-3.0 upstream `TakeruF/androp` (`lyra_express.py`, `lyra_sender.py`).

use crate::fs_safe::safe_send_filename;
use crate::protocol::lyra::control::{
    Control, PbVal, norm_pb_u32, pb_bytes, pb_fields, pb_message, pb_u64,
};
use crate::protocol::lyra::express::{
    ExpressRow, business, business_part, choice, encode_block, node, number, offset, parse_express,
    val_bytes, val_u32,
};
use crate::protocol::lyra::mdns::truncate_lyra_label;
use crate::protocol::lyra::session::{
    APP_ID, LOCAL, Session, aes256_gcm_decrypt, aes256_gcm_encrypt,
};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const MAX_BATCH_FILES: usize = 256;
const BUSINESS_PART_SIZE: usize = 992;
const MAX_BUSINESS_PARTS: usize = 128;
const CHUNK_SIZE: usize = 262_144;

pub struct LyraSendResult {
    pub count: usize,
    pub total_bytes: u64,
}

fn file_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic" | "heif") => "image/heic",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("webm") => "video/webm",
        Some("avi") => "video/x-msvideo",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("flac") => "audio/flac",
        Some("m4a" | "aac") => "audio/mp4",
        Some("ogg") => "audio/ogg",
        Some("pdf") => "application/pdf",
        Some("txt" | "log" | "md") => "text/plain",
        Some("json") => "application/json",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("7z") => "application/x-7z-compressed",
        Some("apk") => "application/vnd.android.package-archive",
        Some("doc") => "application/msword",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xls") => "application/vnd.ms-excel",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("ppt") => "application/vnd.ms-powerpoint",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

fn build_exe_digest() -> [u8; 32] {
    if let Ok(exe) = std::env::current_exe()
        && let Ok(mut f) = File::open(exe)
    {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        return hasher.finalize().into();
    }
    Sha256::digest(APP_ID.as_bytes()).into()
}

pub struct ExpressSender {
    pub session: Session,
    pub channel: u32,
}

impl ExpressSender {
    pub fn new(session: Session) -> Self {
        Self { session, channel: 0 }
    }

    async fn write_proxy(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        let key = self.session.key.ok_or_else(|| anyhow::anyhow!("missing_key"))?;
        let remote = (self.session.remote.ok_or_else(|| anyhow::anyhow!("missing_remote"))? & 0xFF) as u8;
        let mut channel = vec![0u8; 16 + body.len()];
        channel[0] = 16;
        channel[1] = 0;
        channel[2] = kind;
        channel[3] = 16;
        channel[4..6].copy_from_slice(&((16 + body.len()) as u16).to_be_bytes());
        channel[16..].copy_from_slice(body);

        let sealed = aes256_gcm_encrypt(&key, &channel)?;
        let mut pkt = Vec::with_capacity(5 + sealed.len());
        pkt.push(33);
        pkt.push(4);
        pkt.extend_from_slice(&((sealed.len() + 5) as u16).to_be_bytes());
        pkt.push(remote);
        pkt.extend_from_slice(&sealed);
        self.session.control.write(&pkt).await
    }

    async fn read_proxy(&mut self, expected: u8, timeout: Duration) -> Result<Vec<u8>> {
        let key = self.session.key.ok_or_else(|| anyhow::anyhow!("missing_key"))?;
        let packet = self.session.control.read(timeout).await?;
        let hdr = &packet[..packet.len().min(6)];
        if packet.len() < 33 || packet[0..2] != [33, 4] {
            bail!("expected_proxy (len={}, hdr={hdr:02x?})", packet.len());
        }
        let data = aes256_gcm_decrypt(&key, &packet[5..])?;
        if data.len() < 16 || data[2] != expected {
            bail!("proxy_kind (got={:?}, expected={expected})", data.get(2));
        }
        Ok(data[16..].to_vec())
    }

    pub async fn start(&mut self) -> Result<([u8; 16], u8, u16)> {
        let ack = self.session.logical(3, 4, &pb_message(&[(1, PbVal::Int(0))]))?;
        self.session.control.write(&ack).await?;
        self.write_proxy(
            5,
            &pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Int(LOCAL)), (3, PbVal::Int(128))]),
        )
        .await?;
        let raw_reply = self.read_proxy(6, Duration::from_secs(8)).await?;
        let reply = pb_fields(&raw_reply)?;
        let ch = pb_u64(&reply, 2)
            .and_then(norm_pb_u32)
            .ok_or_else(|| anyhow::anyhow!("proxy_rejected"))?;
        if pb_u64(&reply, 3).unwrap_or(0) != 0 || ch == 0 {
            bail!("proxy_rejected");
        }
        self.channel = ch as u32;

        let hello = self.event(1, Duration::from_secs(8)).await?;
        let key_slice = val_bytes(&hello, 4, 5)?;
        let key: [u8; 16] = key_slice.try_into().map_err(|_| anyhow::anyhow!("invalid_stream"))?;
        let count_bytes = val_bytes(&hello, 5, 1)?;
        let port = val_u32(&hello, 3)?;
        if count_bytes.len() != 1 || !(1..=8).contains(&count_bytes[0]) || !(1024..=65535).contains(&port) {
            bail!("invalid_stream");
        }
        Ok((key, count_bytes[0], port as u16))
    }

    async fn event(&mut self, expected: u16, timeout: Duration) -> Result<ExpressRow> {
        let mut assembled = Vec::new();
        let mut index = 0u16;
        let mut total = 0u16;
        tokio::time::timeout(timeout, async {
            loop {
                let body = self.read_proxy(1, timeout).await?;
                if body.len() < 8 || body[4] != 0x82 {
                    bail!("rtm_header (len={}, b4={:?})", body.len(), body.get(4));
                }
                let rtm_off = (body[5] & 15) as usize;
                let (at, count, payload_start) = if rtm_off == 4 {
                    (0u16, 1u16, 8usize)
                } else {
                    if body.len() < 12 {
                        bail!("rtm_header_short (len={})", body.len());
                    }
                    let rtm_len = u16::from_be_bytes([body[6], body[7]]) as usize;
                    if rtm_len != body.len() - 4 {
                        bail!("rtm_len_mismatch (declared={rtm_len}, actual={})", body.len() - 4);
                    }
                    let at = u16::from_be_bytes([body[8], body[9]]);
                    let cnt = u16::from_be_bytes([body[10], body[11]]);
                    (at, cnt, 12usize)
                };
                if index == 0 {
                    total = count;
                }
                if at != index || count != total || !(1..=128).contains(&count) {
                    bail!("rtm_fragment (at={at}, idx={index}, count={count}, total={total})");
                }
                let slice = &body[payload_start..];
                if assembled.len() + slice.len() > 1_048_576 {
                    bail!("rtm_size");
                }
                assembled.extend_from_slice(slice);
                index += 1;
                if index == total {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("rtm_event_timeout"))??;

        parse_express(&assembled, expected)
    }

    async fn post(&mut self, data: &[u8]) -> Result<()> {
        let mut body = Vec::with_capacity(12 + data.len());
        body.extend_from_slice(&self.channel.to_be_bytes());
        body.push(0x82);
        body.push(0x38);
        body.extend_from_slice(&((data.len() + 8) as u16).to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(data);
        self.write_proxy(1, &body).await
    }

    async fn receipt(&mut self, kind: u64, serial: u64, task: Option<&[u8]>, timeout: Duration) -> Result<()> {
        let ev = self.event(2, timeout).await?;
        if task.is_some() && val_bytes(&ev, 2, 1)? != [0] {
            bail!("multipart");
        }
        let resp = pb_fields(val_bytes(&ev, 1, 5)?)?;
        if pb_u64(&resp, 1) != Some(kind) {
            bail!("business_phase");
        }
        let res = pb_fields(pb_bytes(&resp, 2).ok_or_else(|| anyhow::anyhow!("not_accepted"))?)?;
        if let Some(tid) = task
            && pb_bytes(&res, 2).unwrap_or(tid) != tid
        {
            bail!("task_id");
        }
        if pb_u64(&res, 1) != Some(serial) || pb_u64(&res, 3).unwrap_or(0) != 0 {
            bail!("对方未接受传输请求");
        }
        Ok(())
    }

    async fn post_invitation(&mut self, payload: &[u8]) -> Result<()> {
        let chunks: Vec<&[u8]> = payload.chunks(BUSINESS_PART_SIZE).collect();
        if chunks.is_empty() || chunks.len() > MAX_BUSINESS_PARTS {
            bail!("file_limit");
        }
        let total_chunks = chunks.len();
        tokio::time::timeout(Duration::from_secs(20), async {
            for (idx, part) in chunks.into_iter().enumerate() {
                while self.session.control.unacked_len() >= 16 {
                    self.session.control.pump_acks().await?;
                }
                let more = idx + 1 < total_chunks;
                self.post(&business_part(1, part, more)).await?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("post_invitation_timeout"))?
    }
}

struct SendItem {
    path: PathBuf,
    name: String,
    size: u64,
    mime: &'static str,
}

fn prepare_send_items(paths: &[PathBuf]) -> Result<(Vec<SendItem>, u64)> {
    if paths.is_empty() || paths.len() > MAX_BATCH_FILES {
        bail!("请选择 1 到 {MAX_BATCH_FILES} 个普通文件");
    }
    let mut items = Vec::with_capacity(paths.len());
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for path in paths {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("读取文件失败: {}", path.display()))?;
        if !meta.file_type().is_file() {
            bail!("不支持发送目录或符号链接: {}", path.display());
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("无效文件名"))?
            .to_string();
        let key = safe_send_filename(&name)?;
        if !seen.insert(key) {
            bail!("批量发送不能包含重名文件: {name}");
        }
        let size = meta.len();
        total = total.checked_add(size).ok_or_else(|| anyhow::anyhow!("文件总大小溢出"))?;
        if total > i64::MAX as u64 {
            bail!("文件总大小超过限制");
        }
        items.push(SendItem {
            path: path.clone(),
            name,
            size,
            mime: file_mime_type(path),
        });
    }
    Ok((items, total))
}

async fn open_tcp_lanes(
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    tcp_port: u16,
    count: u8,
) -> Result<Vec<TcpStream>> {
    let mut lanes = Vec::with_capacity(count as usize);
    let target = SocketAddr::V4(SocketAddrV4::new(peer_ip, tcp_port));
    for _ in 0..count {
        let sock = TcpSocket::new_v4()?;
        sock.bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0)))?;
        let stream = tokio::time::timeout(Duration::from_secs(5), sock.connect(target))
            .await
            .map_err(|_| anyhow::anyhow!("连接接收端 TCP 通道超时"))??;
        let _ = stream.set_nodelay(true);
        lanes.push(stream);
    }
    Ok(lanes)
}

/// Send one or more regular files to a discovered Xiaomi Share (Lyra) phone or tablet.
pub async fn send_lyra_files(
    peer_ip: Ipv4Addr,
    peer_port: u16,
    medium: u16,
    local_ip: Ipv4Addr,
    display_name: &str,
    paths: &[PathBuf],
) -> Result<LyraSendResult> {
    let (items, total_bytes) = prepare_send_items(paths)?;
    let label = truncate_lyra_label(display_name);
    let digest = build_exe_digest();

    let udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0))).await?;
    udp.connect(SocketAddr::V4(SocketAddrV4::new(peer_ip, peer_port))).await?;

    let mut session = Session::new(Control::new(udp));
    session.negotiate(medium, &label).await.context("小米互传握手失败")?;
    session.open_service(APP_ID, &digest).await.context("打开小米互传服务失败")?;

    let mut express = ExpressSender::new(session);
    let (tcp_key, lane_count, tcp_port) = express.start().await.context("启动 Express 通道失败")?;
    let mut lanes = open_tcp_lanes(local_ip, peer_ip, tcp_port, lane_count).await?;

    let task_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let task_id = task_ms.to_string().into_bytes();

    let mut inv_fields = vec![
        (1u32, PbVal::Int(1)),
        (2, PbVal::Bytes(label)),
        (3, PbVal::Bytes(task_id.clone())),
    ];
    for (idx, item) in items.iter().enumerate() {
        let fid = (idx + 1).to_string().into_bytes();
        let entry = pb_message(&[
            (1, PbVal::Bytes(item.name.as_bytes().to_vec())),
            (2, PbVal::Int(item.size)),
            (3, PbVal::Bytes(fid)),
            (5, PbVal::Bytes(item.mime.as_bytes().to_vec())),
        ]);
        inv_fields.push((5, PbVal::Bytes(entry)));
    }
    inv_fields.push((7, PbVal::Bytes(b"android.intent.action.SEND".to_vec())));
    inv_fields.push((10, PbVal::Bytes(APP_ID.as_bytes().to_vec())));
    let invitation = pb_message(&inv_fields);

    let is_batch = items.len() > 1;
    if is_batch {
        let payload = pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Bytes(invitation))]);
        express.post_invitation(&payload).await?;
        express
            .receipt(2, 1, Some(&task_id), Duration::from_secs(40))
            .await?;
    } else {
        express.post(&business(1, 1, &invitation)).await?;
        express.receipt(2, 1, None, Duration::from_secs(40)).await?;
    }

    let mut stripe_idx = 0usize;
    let mut buf = vec![0u8; CHUNK_SIZE];
    for (idx, item) in items.iter().enumerate() {
        let stream_id = (idx + 1) as u32;
        let fid = stream_id.to_string().into_bytes();
        express
            .post(&choice(
                3,
                &[
                    number(0, 0),
                    number(1, stream_id),
                    offset(2, item.size),
                    node(5, 3, &[]),
                    node(5, 4, item.name.as_bytes()),
                    node(5, 5, &fid),
                ],
            ))
            .await?;
        let mode = express.event(4, Duration::from_secs(10)).await?;
        let parallel = val_u32(&mode, 2)?;
        if val_u32(&mode, 1)? != stream_id || (parallel != 1 && parallel != 2) {
            bail!("stream_mode");
        }

        let mut file = File::open(&item.path)
            .with_context(|| format!("打开文件失败: {}", item.path.display()))?;
        let mut pos = 0u64;
        let mut last_hb = std::time::Instant::now();
        while pos < item.size {
            let want = ((item.size - pos) as usize).min(CHUNK_SIZE);
            file.read_exact(&mut buf[..want])?;
            let block = encode_block(&tcp_key, pos, &buf[..want], stream_id)?;
            let lane_i = if parallel == 2 { stripe_idx % lanes.len() } else { 0 };
            stripe_idx = stripe_idx.wrapping_add(1);
            tokio::time::timeout(Duration::from_secs(15), lanes[lane_i].write_all(&block))
                .await
                .map_err(|_| anyhow::anyhow!("发送文件分块超时"))??;
            pos += want as u64;
            if last_hb.elapsed() >= Duration::from_millis(250) {
                let _ = express.session.control.poll_heartbeats().await;
                last_hb = std::time::Instant::now();
            }
        }
        // Empty EOF marker block
        let eof_block = encode_block(&tcp_key, pos, &[], stream_id)?;
        let lane_i = if parallel == 2 { stripe_idx % lanes.len() } else { 0 };
        stripe_idx = stripe_idx.wrapping_add(1);
        tokio::time::timeout(Duration::from_secs(15), lanes[lane_i].write_all(&eof_block))
            .await
            .map_err(|_| anyhow::anyhow!("发送结束块超时"))??;
        lanes[lane_i].flush().await?;

        let done_secs = (30 + item.size / (16 * 1024 * 1024)).min(180);
        let done = express.event(5, Duration::from_secs(done_secs)).await?;
        if val_u32(&done, 1)? != stream_id || val_u32(&done, 2)? != 1 {
            bail!("stream_failed");
        }
    }

    let finish_body = pb_message(&[(1, PbVal::Int(2)), (2, PbVal::Bytes(task_id.clone()))]);
    express.post(&business(2, 7, &finish_body)).await?;
    let receipt_secs = (60 + total_bytes / (16 * 1024 * 1024)).min(300);
    express
        .receipt(
            8,
            2,
            if is_batch { Some(&task_id) } else { None },
            Duration::from_secs(receipt_secs),
        )
        .await?;

    Ok(LyraSendResult {
        count: items.len(),
        total_bytes,
    })
}
