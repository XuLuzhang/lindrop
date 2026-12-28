// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Lyra Express TLV nodes, AES-128-GCM TCP block framing, and secondary UDP Lane.
//!
//! Ported from GPL-3.0 upstream `TakeruF/androp` (`lyra_express.py`, `lyra_lane.py`, `lyra_receiver.py`).

use crate::protocol::lyra::control::{
    CONVERSATION, Control, KCP_HEADER_LEN, KCP_PUSH, KcpHeader, PbMap, PbVal, norm_pb_u32,
    pb_bytes, pb_fields, pb_message, pb_u64,
};
use crate::protocol::lyra::session::{ReceiverSession, aes256_gcm_decrypt, aes256_gcm_encrypt};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use anyhow::{Result, bail};
use rand::RngCore;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UdpSocket;
use tracing::{info, warn};

pub type ExpressRow = BTreeMap<u16, (u16, Vec<u8>)>;

pub fn node(kind: u16, tag: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + data.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn number(tag: u16, val: u32) -> Vec<u8> {
    node(3, tag, &val.to_be_bytes())
}

pub fn offset(tag: u16, val: u64) -> Vec<u8> {
    node(4, tag, &val.to_be_bytes())
}

pub fn choice(branch: u16, values: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = values.iter().map(Vec::len).sum();
    let mut inner_bytes = Vec::with_capacity(total);
    for v in values {
        inner_bytes.extend_from_slice(v);
    }
    let inside = node(256, branch, &inner_bytes);
    let mut outer_payload = Vec::with_capacity(2 + inside.len());
    outer_payload.extend_from_slice(&branch.to_be_bytes());
    outer_payload.extend_from_slice(&inside);
    node(257, 65535, &outer_payload)
}

pub fn business_part(serial: u32, payload: &[u8], more: bool) -> Vec<u8> {
    choice(
        2,
        &[
            number(0, serial),
            node(5, 1, payload),
            node(1, 2, &[u8::from(more)]),
        ],
    )
}

pub fn business(serial: u32, kind: u64, data: &[u8]) -> Vec<u8> {
    let wrapped = pb_message(&[(1, PbVal::Int(kind)), (2, PbVal::Bytes(data.to_vec()))]);
    business_part(serial, &wrapped, false)
}

pub fn parse_express(data: &[u8], expected: u16) -> Result<ExpressRow> {
    if data.len() < 18 {
        bail!("short_express");
    }
    let k1 = u16::from_be_bytes([data[0], data[1]]);
    let t1 = u16::from_be_bytes([data[2], data[3]]);
    let l1 = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let br = u16::from_be_bytes([data[8], data[9]]);
    let k2 = u16::from_be_bytes([data[10], data[11]]);
    let t2 = u16::from_be_bytes([data[12], data[13]]);
    let l2 = u32::from_be_bytes([data[14], data[15], data[16], data[17]]) as usize;
    if (k1, t1, l1, br, k2, t2, l2)
        != (257, 65535, data.len() - 8, expected, 256, expected, data.len() - 18)
    {
        bail!("express_phase (got={br}, expected={expected})");
    }
    let mut result = BTreeMap::new();
    let mut pos = 18;
    let mut count = 0usize;
    while pos < data.len() {
        if data.len() - pos < 8 {
            bail!("short_node");
        }
        let kind = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let tag = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let size = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
        pos += 8;
        if size > data.len() - pos || count >= 128 {
            bail!("invalid_node");
        }
        result.insert(tag, (kind, data[pos..pos + size].to_vec()));
        count += 1;
        pos += size;
    }
    Ok(result)
}

pub fn val_u32(row: &ExpressRow, tag: u16) -> Result<u32> {
    let Some((kind, data)) = row.get(&tag) else {
        bail!("field_type");
    };
    if *kind != 3 || data.len() != 4 {
        bail!("integer_size");
    }
    Ok(u32::from_be_bytes([data[0], data[1], data[2], data[3]]))
}

pub fn val_bytes(row: &ExpressRow, tag: u16, expected_kind: u16) -> Result<&[u8]> {
    let Some((kind, data)) = row.get(&tag) else {
        bail!("field_type");
    };
    if *kind != expected_kind {
        bail!("field_type");
    }
    Ok(data)
}

pub fn encode_block(key: &[u8; 16], position: u64, data: &[u8], stream: u32) -> Result<Vec<u8>> {
    let metadata = choice(
        256,
        &[
            node(5, 0, &[]),
            number(1, stream),
            offset(2, position),
            number(3, data.len() as u32),
        ],
    );
    let mut plain = Vec::with_capacity(data.len() + metadata.len() + 2);
    plain.extend_from_slice(data);
    plain.extend_from_slice(&metadata);
    plain.extend_from_slice(&(metadata.len() as u16).to_be_bytes());

    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("aes128_key"))?;
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let sealed = cipher
        .encrypt(Nonce::from_slice(&iv), plain.as_slice())
        .map_err(|_| anyhow::anyhow!("aes128_encrypt"))?;
    let ct_len = sealed.len() - 16;
    let total_body = (sealed.len() + 12) as u32;
    let mut out = Vec::with_capacity(10 + total_body as usize);
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(&total_body.to_be_bytes());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&sealed[ct_len..]); // tag first on wire
    out.extend_from_slice(&sealed[..ct_len]); // ciphertext after tag
    Ok(out)
}

pub async fn read_block<R: AsyncRead + Unpin>(
    reader: &mut R,
    key: &[u8; 16],
    stream: u32,
    pos: u64,
    remaining: u64,
) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 10];
    reader.read_exact(&mut hdr).await?;
    let length = u32::from_be_bytes([hdr[6], hdr[7], hdr[8], hdr[9]]) as usize;
    let max_len = (remaining.min(4_194_304) as usize) + 1024;
    if length < 48 || length > max_len {
        bail!("block_length");
    }
    let mut packet = vec![0u8; length];
    reader.read_exact(&mut packet).await?;

    let mut ct_and_tag = Vec::with_capacity(length - 12);
    ct_and_tag.extend_from_slice(&packet[28..]);
    ct_and_tag.extend_from_slice(&packet[12..28]);

    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("aes128_key"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&packet[..12]), ct_and_tag.as_slice())
        .map_err(|_| anyhow::anyhow!("block_decrypt"))?;
    if plain.len() < 2 {
        bail!("block_size");
    }
    let end = plain.len() - 2;
    let meta_len = u16::from_be_bytes([plain[end], plain[end + 1]]) as usize;
    if meta_len > end {
        bail!("block_size");
    }
    let n = end - meta_len;
    if (n as u64) > remaining || (n == 0 && remaining > 0) {
        bail!("block_size");
    }
    let row = parse_express(&plain[n..end], 256)?;
    if val_u32(&row, 1)? != stream
        || val_bytes(&row, 2, 4)? != pos.to_be_bytes()
        || val_u32(&row, 3)? != n as u32
    {
        bail!("block_metadata");
    }
    Ok(plain[..n].to_vec())
}

fn port_parameters(info: &PbMap, connection: u64, inline: Option<&[u8]>) -> Result<([u8; 32], u64)> {
    let key_slice = pb_bytes(info, 4).ok_or_else(|| anyhow::anyhow!("port_key_missing (tags={:?})", info.keys().collect::<Vec<_>>()))?;
    let key: [u8; 32] = key_slice
        .try_into()
        .map_err(|_| anyhow::anyhow!("port_key_length (len={})", key_slice.len()))?;
    let req_raw = pb_u64(info, 1).ok_or_else(|| anyhow::anyhow!("port_request_id_missing"))?;
    let req_norm = norm_pb_u32(req_raw).ok_or_else(|| anyhow::anyhow!("port_request_id_range ({req_raw})"))?;
    let ver = pb_u64(info, 2).unwrap_or(1);
    if req_norm == 0 || ver != 1 {
        bail!("port_version (req={req_norm}, ver={ver})");
    }
    let info_conn = match pb_u64(info, 3) {
        Some(raw) => Some(norm_pb_u32(raw).ok_or_else(|| anyhow::anyhow!("port_conn_range ({raw})"))?),
        None => None,
    };
    if info_conn.unwrap_or(connection) != connection {
        let raw_inline = inline.ok_or_else(|| {
            anyhow::anyhow!(
                "port_session (conn={connection}, info_conn={info_conn:?}, inline=none)"
            )
        })?;
        if raw_inline.is_empty() || raw_inline.len() > 96 {
            bail!("port_session_len (len={})", raw_inline.len());
        }
        let announced = pb_fields(raw_inline)?;
        let ann_conn = pb_u64(&announced, 3).and_then(norm_pb_u32);
        let ann_req = pb_u64(&announced, 1).and_then(norm_pb_u32);
        if pb_u64(&announced, 2).unwrap_or(1) != 1
            || ann_conn != info_conn
            || info_conn.is_none()
            || ann_req != Some(req_norm)
            || pb_bytes(&announced, 4) != Some(key_slice)
        {
            bail!(
                "port_conflict (conn={connection}, info_conn={info_conn:?}, ann_conn={ann_conn:?}, ann_req={ann_req:?}, req={req_norm})"
            );
        }
    }
    Ok((key, req_raw))
}

/// Secondary encrypted UDP KCP event lane used by the receiver (`lyra_lane.py`).
pub struct Lane {
    pub control: Control,
    pub key: [u8; 32],
}

impl Lane {
    pub fn new(sock: UdpSocket) -> Self {
        Self {
            control: Control::new(sock),
            key: [0u8; 32],
        }
    }

    pub async fn associate(&mut self, session: &mut ReceiverSession) -> Result<()> {
        let sess_key = session.key.ok_or_else(|| anyhow::anyhow!("missing_session_key"))?;
        let remote = session.remote.ok_or_else(|| anyhow::anyhow!("missing_remote"))? as u8;
        let packet = session.control.read(Duration::from_secs(6)).await?;
        let hdr_preview = &packet[..packet.len().min(16)];
        if packet.len() < 40
            || packet[0..2] != [0x29, 0x04]
            || packet[4] != 1
            || (packet[5] != 0 && packet[5] != 1)
        {
            bail!("port_packet (len={}, hdr={hdr_preview:02x?})", packet.len());
        }
        let encrypted_port = packet[5] == 1;
        let inline_key: Option<[u8; 32]> = session
            .inline_port
            .as_deref()
            .and_then(|raw| pb_fields(raw).ok())
            .and_then(|m| pb_bytes(&m, 4).and_then(|b| b.try_into().ok()));

        let data = if encrypted_port {
            aes256_gcm_decrypt(&sess_key, &packet[6..])?
        } else {
            if packet.len() < 22
                || packet[6..10] != [0x10, 0x00, 0x02, 0x10]
                || u16::from_be_bytes([packet[10], packet[11]]) as usize != packet.len() - 6
            {
                bail!("port_plain_header (len={}, hdr={hdr_preview:02x?})", packet.len());
            }
            packet[6..].to_vec()
        };
        let mode_name = if encrypted_port { "encrypted(flag=1)" } else { "inline_auth_plain(flag=0)" };
        info!("[小米互传] 通道请求解码成功 mode={mode_name} data_len={}", data.len());

        let data_hdr = &data[..data.len().min(6)];
        if data.len() < 16
            || data[0..4] != [0x10, 0x00, 0x02, 0x10]
            || u16::from_be_bytes([data[4], data[5]]) as usize != data.len()
        {
            bail!("port_request (mode={mode_name}, len={}, hdr={data_hdr:02x?})", data.len());
        }
        let info = pb_fields(&data[16..])?;
        let (lane_key, req_id) = port_parameters(&info, session.connection, session.inline_port.as_deref())?;
        if !encrypted_port && inline_key.as_ref() != Some(&lane_key) {
            bail!("unauthenticated_plain_port");
        }
        self.key = lane_key;

        let token = (rand::random::<u32>() % 0x3fff_ffff) + 1;
        let lane_port = self.control.sock.local_addr()?.port() as u64;
        info!("[小米互传] 收到通道请求 req_id={req_id} mode={mode_name}，已分配次级 UDP 端口 {lane_port}");
        let reply = pb_message(&[
            (1, PbVal::Int(req_id)),
            (2, PbVal::Int(token as u64)),
            (3, PbVal::Int(lane_port)),
            (5, PbVal::Int(1)),
        ]);
        let mut frame = vec![0u8; 16 + reply.len()];
        frame[0] = 16;
        frame[1] = 0;
        frame[2] = 3;
        frame[3] = 16;
        frame[4..6].copy_from_slice(&((16 + reply.len()) as u16).to_be_bytes());
        frame[16..].copy_from_slice(&reply);

        let reply_body = if encrypted_port {
            aes256_gcm_encrypt(&sess_key, &frame)?
        } else {
            frame
        };
        let mut pkt = Vec::with_capacity(6 + reply_body.len());
        pkt.push(41);
        pkt.push(4);
        pkt.extend_from_slice(&((reply_body.len() + 6) as u16).to_be_bytes());
        pkt.push(remote);
        pkt.push(u8::from(encrypted_port));
        pkt.extend_from_slice(&reply_body);
        session.control.write(&pkt).await?;

        let peer_ip = match session.control.sock.peer_addr()? {
            SocketAddr::V4(v4) => IpAddr::V4(*v4.ip()),
            other => other.ip(),
        };
        let mut buf = vec![0u8; 65535];
        let mut main_buf = vec![0u8; 4096];
        let mut retransmit = tokio::time::interval(Duration::from_millis(350));
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                tokio::select! {
                    _ = retransmit.tick() => {
                        let _ = session.control.flush().await;
                    }
                    Ok(mn) = session.control.sock.recv(&mut main_buf) => {
                        let _ = session.control.input(&main_buf[..mn]).await;
                    }
                    res = self.control.sock.recv_from(&mut buf) => {
                        let (n, addr) = res?;
                        if addr.ip() != peer_ip || addr.port() < 1024 || n < KCP_HEADER_LEN {
                            warn!("[小米互传] 次级端口忽略非预期包 from={addr} len={n}");
                            continue;
                        }
                        let Ok(hdr) = KcpHeader::unpack(&buf[..n]) else {
                            continue;
                        };
                        let size = hdr.len as usize;
                        if (hdr.conv, hdr.cmd, hdr.frag, hdr.sn, hdr.una) != (CONVERSATION, KCP_PUSH, 0, 0, 0)
                            || size > 256
                            || KCP_HEADER_LEN + size > n
                        {
                            warn!("[小米互传] 次级端口忽略非初始 KCP 包 from={addr} cmd={} sn={} len={size}", hdr.cmd, hdr.sn);
                            continue;
                        }
                        let Ok(row) = parse_express(&buf[KCP_HEADER_LEN..KCP_HEADER_LEN + size], 0) else {
                            warn!("[小米互传] 次级端口 Express 令牌解析失败 from={addr} len={size}");
                            continue;
                        };
                        if val_u32(&row, 0).ok() != Some(token) {
                            warn!("[小米互传] 次级端口令牌不匹配 from={addr}");
                            continue;
                        }
                        self.control.sock.connect(addr).await?;
                        self.control.input(&buf[..n]).await?;
                        self.control.drain_buffer(size);
                        info!("[小米互传] 次级通道握手成功 peer={addr}");
                        return Ok::<(), anyhow::Error>(());
                    }
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("lane_associate_timeout (lane_port={lane_port}, peer={peer_ip})"))??;

        self.control
            .write(&choice(4, &[number(0, token), number(1, 0xff00)]))
            .await?;
        self.drain().await
    }

    pub async fn drain(&mut self) -> Result<()> {
        self.control.drain_unacked(Duration::from_secs(4)).await
    }

    pub async fn post(&mut self, data: &[u8]) -> Result<()> {
        let sealed = aes256_gcm_encrypt(&self.key, &choice(1, &[node(5, 0, data)]))?;
        let mut pkt = Vec::with_capacity(8 + sealed.len());
        pkt.extend_from_slice(&0x8258u16.to_be_bytes());
        pkt.extend_from_slice(&((sealed.len() + 8) as u16).to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&sealed);
        self.control.write(&pkt).await
    }

    pub async fn event(&mut self, expected: u16, timeout: Duration) -> Result<ExpressRow> {
        let mut assembled = Vec::new();
        let mut index = 0u16;
        let mut total = 0u16;
        tokio::time::timeout(timeout, async {
            loop {
                let packet = self.control.read(timeout).await?;
                if packet.len() < 36 || packet[0] != 130 {
                    bail!("lane_header");
                }
                let offset = (packet[1] & 15) as usize;
                if offset != 4 && offset != 8 {
                    bail!("lane_offset");
                }
                let (at, count) = if offset == 8 {
                    (
                        u16::from_be_bytes([packet[4], packet[5]]),
                        u16::from_be_bytes([packet[6], packet[7]]),
                    )
                } else {
                    (0, 1)
                };
                if index == 0 {
                    total = count;
                }
                if at != index || count != total || !(1..=128).contains(&count) {
                    bail!("lane_fragment");
                }
                let plain = aes256_gcm_decrypt(&self.key, &packet[offset..])?;
                if plain.is_empty() || assembled.len() + plain.len() > 1_048_576 {
                    bail!("lane_size");
                }
                assembled.extend_from_slice(&plain);
                index += 1;
                if index == total {
                    break;
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("lane_event_timeout"))??;

        let outer = parse_express(&assembled, 1)?;
        let inner = val_bytes(&outer, 0, 5)?;
        parse_express(inner, expected)
    }
}
