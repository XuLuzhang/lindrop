// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Xiaomi Share (Lyra) LAN receiver: P-256 ECDH handshake, secondary Lane, single & batch TCP receive.
//!
//! Ported from GPL-3.0 upstream `TakeruF/androp` (`lyra_receiver.py`, `lyra_listen.py`, `lyra_incoming_batch.py`).

use crate::fs_safe::{available_disk_space, publish_exclusive, sanitize_received_filename};
use crate::net::LanInterface;
use crate::protocol::lyra::control::{
    CONVERSATION, Control, KCP_HEADER_LEN, KCP_PUSH, KcpHeader, PbMap, PbVal, pb_bytes,
    pb_fields_repeated, pb_fields_with_limit, pb_message, pb_u64, unpack,
};
use crate::protocol::lyra::express::{Lane, choice, node, number, read_block, val_bytes, val_u32};
use crate::protocol::lyra::session::ReceiverSession;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

const MAX_BUSINESS: usize = 1024 * 1024;
const MAX_FILES: usize = 256;
const MIN_FREE_MARGIN: u64 = 16 * 1024 * 1024;

pub struct LyraOffer {
    pub file_count: usize,
    pub total_bytes: u64,
    pub first_name: String,
    pub device_kind: String,
    pub peer_label: String,
}

pub struct LyraReceivedFile {
    pub path: String,
    pub bytes: u64,
}

pub struct LyraReceiveResult {
    pub peer_label: String,
    pub device_kind: String,
    pub files: Vec<LyraReceivedFile>,
    pub total_bytes: u64,
    pub accepted: bool,
}

struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Check if an incoming UDP packet on the advertised Lyra port is a valid initial KCP sync packet.
pub fn is_eligible_initial_packet(lan: &LanInterface, peer: SocketAddrV4, packet: &[u8]) -> bool {
    let ip = *peer.ip();
    if !lan.contains(ip) || ip == lan.address || peer.port() < 1024 || packet.len() < KCP_HEADER_LEN {
        return false;
    }
    let Ok(hdr) = KcpHeader::unpack(packet) else {
        return false;
    };
    let size = hdr.len as usize;
    (hdr.conv, hdr.cmd, hdr.frag, hdr.sn, hdr.una) == (CONVERSATION, KCP_PUSH, 0, 0, 0)
        && (4..=1500).contains(&size)
        && KCP_HEADER_LEN + size <= packet.len()
        && packet[KCP_HEADER_LEN..KCP_HEADER_LEN + 2] == [0x09, 0x04]
}

/// Extract optional device type hint (1 = phone, 2 = tablet) from the initial sync packet.
pub fn sync_device_type(packet: &[u8]) -> Option<u64> {
    if packet.len() < KCP_HEADER_LEN + 4 {
        return None;
    }
    let hdr = KcpHeader::unpack(packet).ok()?;
    let size = hdr.len as usize;
    if size < 4 || KCP_HEADER_LEN + size > packet.len() {
        return None;
    }
    let payload = &packet[KCP_HEADER_LEN..KCP_HEADER_LEN + size];
    let frame_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if frame_len > payload.len() {
        return None;
    }
    let (family, physical) = unpack(&payload[..frame_len]).ok()?;
    if family == 9 && pb_u64(&physical, 2) == Some(1) {
        let info = pb_fields_with_limit(pb_bytes(&physical, 3)?, MAX_BUSINESS).ok()?;
        let dev = pb_fields_with_limit(pb_bytes(&info, 2)?, MAX_BUSINESS).ok()?;
        return pb_u64(&dev, 5);
    }
    None
}

#[derive(Debug, Clone)]
struct ManifestEntry {
    name: String,
    size: u64,
    identity: Vec<u8>,
    digest_hex: Option<String>,
}

fn parse_manifest_entry(raw_entry: &[u8]) -> Result<ManifestEntry> {
    let entry = pb_fields_with_limit(raw_entry, MAX_BUSINESS)?;
    let raw_name = pb_bytes(&entry, 1).ok_or_else(|| anyhow::anyhow!("file_name"))?;
    if raw_name.is_empty() || raw_name.len() > 512 {
        bail!("file_name");
    }
    let raw_str = std::str::from_utf8(raw_name).map_err(|_| anyhow::anyhow!("file_name"))?;
    let name = sanitize_received_filename(raw_str)?;
    let size = pb_u64(&entry, 2).unwrap_or(0);
    if size > i64::MAX as u64 {
        bail!("invalid_size");
    }
    let identity = pb_bytes(&entry, 3)
        .ok_or_else(|| anyhow::anyhow!("file_id"))?
        .to_vec();
    if identity.is_empty() || identity.len() > 256 {
        bail!("file_id");
    }
    let digest_hex = if let Some(d) = pb_bytes(&entry, 4)
        && !d.is_empty()
    {
        if d.len() != 64 || !d.iter().all(|b| b.is_ascii_hexdigit()) {
            bail!("digest");
        }
        Some(String::from_utf8_lossy(d).to_ascii_lowercase())
    } else {
        None
    };
    Ok(ManifestEntry {
        name,
        size,
        identity,
        digest_hex,
    })
}

fn parse_invitation(data: &[u8]) -> Result<(u64, Option<Vec<u8>>, Vec<ManifestEntry>, u64)> {
    let (scalars, repeated) = pb_fields_repeated(data, 5, MAX_FILES)?;
    if repeated.is_empty() {
        bail!("empty_invitation");
    }
    let serial = pb_u64(&scalars, 1).unwrap_or(0);
    let task_id = pb_bytes(&scalars, 3).map(|b| b.to_vec());
    if repeated.len() > 1 {
        let Some(ref tid) = task_id else {
            bail!("task_id");
        };
        if tid.is_empty() || tid.len() > 256 {
            bail!("task_id");
        }
    }
    let mut entries = Vec::with_capacity(repeated.len());
    let mut seen_ids = HashSet::new();
    let mut total = 0u64;
    for raw in &repeated {
        let item = parse_manifest_entry(raw)?;
        if !seen_ids.insert(item.identity.clone()) {
            bail!("duplicate_file_id");
        }
        total = total.checked_add(item.size).ok_or_else(|| anyhow::anyhow!("invalid_size"))?;
        if total > i64::MAX as u64 {
            bail!("invalid_size");
        }
        entries.push(item);
    }
    Ok((serial, task_id, entries, total))
}

async fn request_business(lane: &mut Lane, expected_kind: u64) -> Result<Vec<u8>> {
    let mut parts = Vec::new();
    let mut expected_seq = None;
    tokio::time::timeout(Duration::from_secs(20), async {
        for _ in 0..128 {
            let ev = lane.event(2, Duration::from_secs(20)).await?;
            let seq = val_u32(&ev, 0)?;
            let expected = *expected_seq.get_or_insert(seq);
            let flag = val_bytes(&ev, 2, 1)?;
            let piece = val_bytes(&ev, 1, 5)?;
            if seq != expected
                || (flag != [0] && flag != [1])
                || piece.is_empty()
                || parts.len() + piece.len() > MAX_BUSINESS
            {
                bail!("multipart");
            }
            parts.extend_from_slice(piece);
            if flag == [0] {
                return Ok::<(), anyhow::Error>(());
            }
        }
        bail!("too_many_parts")
    })
    .await
    .map_err(|_| anyhow::anyhow!("business_timeout"))??;

    let env: PbMap = pb_fields_with_limit(&parts, MAX_BUSINESS)?;
    if pb_u64(&env, 1) != Some(expected_kind) {
        bail!("business_request");
    }
    Ok(pb_bytes(&env, 2).unwrap_or(&[]).to_vec())
}

async fn respond_business(
    lane: &mut Lane,
    lane_serial: &mut u32,
    kind: u64,
    req_serial: u64,
    result: u64,
) -> Result<()> {
    let body = pb_message(&[(1, PbVal::Int(req_serial)), (3, PbVal::Int(result))]);
    let payload = pb_message(&[
        (1, PbVal::Int(kind)),
        (2, PbVal::Bytes(body)),
        (3, PbVal::Int(1)),
    ]);
    lane.post(&choice(
        2,
        &[number(0, *lane_serial), node(5, 1, &payload), node(1, 2, &[0])],
    ))
    .await?;
    *lane_serial = lane_serial.wrapping_add(1);
    Ok(())
}

struct StagingCleanup(Vec<PathBuf>);
impl Drop for StagingCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn create_staging_file(dest_dir: &Path) -> Result<(PathBuf, File)> {
    std::fs::create_dir_all(dest_dir)?;
    for _ in 0..32 {
        let mut rnd = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
        let path = dest_dir.join(format!(".lindrop-lyra-{}.part", hex::encode(rnd)));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("create staging file failed")
}

/// Handle one incoming Xiaomi Share (Lyra) transfer session from an initial KCP UDP packet.
pub async fn receive_lyra_session<F, Fut>(
    udp_sock: UdpSocket,
    peer: SocketAddrV4,
    initial_packet: &[u8],
    local_ip: Ipv4Addr,
    ident: [u8; 4],
    label: &[u8],
    dest_dir: &Path,
    approve_cb: F,
) -> Result<LyraReceiveResult>
where
    F: FnOnce(LyraOffer) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let (device_kind, peer_label) = match sync_device_type(initial_packet) {
        Some(1) => ("phone".to_string(), "小米手机".to_string()),
        Some(2) => ("tablet".to_string(), "小米平板".to_string()),
        _ => ("phone".to_string(), "小米设备".to_string()),
    };

    udp_sock.connect(SocketAddr::V4(peer)).await?;
    let mut control = Control::new(udp_sock);
    control.input(initial_packet).await?;
    let mut session = ReceiverSession::new(control);
    session.accept_service(ident, label).await.context("Lyra 握手失败")?;

    let lane_sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0))).await?;
    let mut lane = Lane::new(lane_sock);
    lane.associate(&mut session).await.context("Lyra 通道协商失败")?;

    // Keep main KCP control channel alive for physical heartbeats across the entire transfer
    // (including >60s large files): continue on idle timeouts, exit only on real socket/protocol errors.
    let mut main_ctrl = session.control;
    let _heartbeat_guard = AbortOnDrop(tokio::spawn(async move {
        loop {
            match main_ctrl.read(Duration::from_secs(30)).await {
                Ok(_) => continue,
                Err(e) if e.to_string().contains("control_timeout") => continue,
                Err(_) => break,
            }
        }
    }));

    let tcp_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(local_ip, 0))).await?;
    let tcp_port = tcp_listener.local_addr()?.port() as u32;
    let mut tcp_key = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut tcp_key);

    lane.post(&choice(
        1,
        &[
            number(0, 0),
            number(1, 1),
            number(2, 0),
            number(3, tcp_port),
            node(5, 4, &tcp_key),
            node(1, 5, &[1]),
            node(1, 6, &[0]),
        ],
    ))
    .await?;
    let mut lane_serial = 1u32;

    let offer_bytes = request_business(&mut lane, 1).await.context("读取传输邀请失败")?;
    let (req_serial, task_id, entries, total_bytes) = parse_invitation(&offer_bytes)?;

    let offer = LyraOffer {
        file_count: entries.len(),
        total_bytes,
        first_name: entries[0].name.clone(),
        device_kind: device_kind.clone(),
        peer_label: peer_label.clone(),
    };

    if !approve_cb(offer).await {
        let _ = respond_business(&mut lane, &mut lane_serial, 2, req_serial, 1).await;
        let _ = lane.drain().await;
        return Ok(LyraReceiveResult {
            peer_label,
            device_kind,
            files: Vec::new(),
            total_bytes: 0,
            accepted: false,
        });
    }

    std::fs::create_dir_all(dest_dir)?;
    let free = available_disk_space(dest_dir).unwrap_or(u64::MAX);
    if free < total_bytes.saturating_add(MIN_FREE_MARGIN) {
        let _ = respond_business(&mut lane, &mut lane_serial, 2, req_serial, 1).await;
        let _ = lane.drain().await;
        bail!("磁盘空间不足");
    }

    respond_business(&mut lane, &mut lane_serial, 2, req_serial, 0).await?;

    // Concurrently pump KCP retransmits/ACKs on `lane` while waiting for the peer's TCP connection
    // so a single Wi-Fi UDP drop of the accept reply never stalls TCP connect.
    let mut lane_pump_buf = vec![0u8; 4096];
    let mut retransmit_tick = tokio::time::interval(Duration::from_millis(350));
    let (mut tcp_stream, tcp_addr) = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            tokio::select! {
                res = tcp_listener.accept() => return res,
                _ = retransmit_tick.tick() => {
                    let _ = lane.control.flush().await;
                }
                Ok(n) = lane.control.sock.recv(&mut lane_pump_buf) => {
                    let _ = lane.control.input(&lane_pump_buf[..n]).await;
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("等待发送端 TCP 连接超时"))??;
    if tcp_addr.ip() != std::net::IpAddr::V4(*peer.ip()) {
        bail!("TCP 来源地址不匹配");
    }
    drop(tcp_listener);

    let mut remaining: HashMap<Vec<u8>, ManifestEntry> = entries
        .iter()
        .cloned()
        .map(|e| (e.identity.clone(), e))
        .collect();
    let mut seen_streams = HashSet::new();
    let mut cleanup = StagingCleanup(Vec::new());
    let mut staged: Vec<(PathBuf, String, u64)> = Vec::with_capacity(entries.len());

    while !remaining.is_empty() {
        let row = lane.event(3, Duration::from_secs(15)).await?;
        let stream = val_u32(&row, 1)?;
        let file_id = val_bytes(&row, 5, 5)?.to_vec();
        if !seen_streams.insert(stream) {
            bail!("duplicate_stream");
        }
        let Some(entry) = remaining.remove(&file_id) else {
            bail!("stream_manifest");
        };
        let declared_size = val_bytes(&row, 2, 4)?;
        if declared_size != entry.size.to_be_bytes() && declared_size != [0xFF; 8] {
            bail!("stream_manifest");
        }
        if let Ok(stream_name) = val_bytes(&row, 4, 5)
            && !stream_name.is_empty()
        {
            let san = std::str::from_utf8(stream_name)
                .ok()
                .and_then(|s| sanitize_received_filename(s).ok());
            if san.as_deref() != Some(entry.name.as_str()) {
                bail!("stream_manifest");
            }
        }

        lane.post(&choice(
            4,
            &[number(0, lane_serial), number(1, stream), number(2, 1)],
        ))
        .await?;
        lane_serial = lane_serial.wrapping_add(1);
        // Ensure the peer KCP-ACKed `choice(4)` (retransmitting every 350ms if Wi-Fi dropped it)
        // before entering the un-cancellable `read_block` TCP loop.
        let _ = lane.drain().await;

        let (tmp_path, mut file) = create_staging_file(dest_dir)?;
        cleanup.0.push(tmp_path.clone());
        let mut pos = 0u64;
        let mut hasher = Sha256::new();
        loop {
            let block = tokio::time::timeout(
                Duration::from_secs(30),
                read_block(&mut tcp_stream, &tcp_key, stream, pos, entry.size - pos),
            )
            .await
            .map_err(|_| anyhow::anyhow!("读取文件分块超时"))??;
            if block.is_empty() {
                break;
            }
            file.write_all(&block)?;
            hasher.update(&block);
            pos += block.len() as u64;
        }
        file.flush()?;
        drop(file);
        if pos != entry.size {
            bail!("incomplete_file");
        }
        if let Some(ref expected_hex) = entry.digest_hex {
            let actual_hex = hex::encode(hasher.finalize());
            if actual_hex != *expected_hex {
                bail!("文件校验和不一致");
            }
        }
        staged.push((tmp_path, entry.name, pos));

        lane.post(&choice(
            5,
            &[number(0, lane_serial), number(1, stream), number(2, 1)],
        ))
        .await?;
        lane_serial = lane_serial.wrapping_add(1);
    }

    let end_bytes = request_business(&mut lane, 7).await.context("等待结束确认失败")?;
    let end_map = pb_fields_with_limit(&end_bytes, MAX_BUSINESS)?;
    if let (Some(expected_tid), Some(actual_tid)) = (task_id.as_deref(), pb_bytes(&end_map, 2))
        && actual_tid != expected_tid
    {
        bail!("task_id");
    }
    let end_serial = pb_u64(&end_map, 1).unwrap_or(0);

    let mut saved_files = Vec::with_capacity(staged.len());
    for (tmp_path, name, size) in staged {
        let final_path = publish_exclusive(&tmp_path, dest_dir, &name)?;
        saved_files.push(LyraReceivedFile {
            path: final_path.to_string_lossy().into_owned(),
            bytes: size,
        });
    }
    cleanup.0.clear();

    respond_business(&mut lane, &mut lane_serial, 8, end_serial, 0).await?;
    let _ = lane.drain().await;

    Ok(LyraReceiveResult {
        peer_label,
        device_kind,
        files: saved_files,
        total_bytes,
        accepted: true,
    })
}
