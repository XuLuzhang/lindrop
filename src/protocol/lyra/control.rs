// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Lyra KCP control channel subset and bounded protobuf wire codec.
//!
//! Ported from GPL-3.0 upstream `TakeruF/androp` (`lyra_control.py`).

use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub const KCP_HEADER_LEN: usize = 24;
pub const CONVERSATION: u32 = 0x1234_5678;
pub const KCP_PUSH: u8 = 81;
pub const KCP_ACK: u8 = 82;
pub const KCP_WASK: u8 = 83;
pub const KCP_WINS: u8 = 84;
pub const MAX_FRAME: usize = 65535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PbVal {
    Int(u64),
    Bytes(Vec<u8>),
}

impl PbVal {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            PbVal::Int(v) => Some(*v),
            PbVal::Bytes(_) => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            PbVal::Bytes(b) => Some(b),
            PbVal::Int(_) => None,
        }
    }
}

pub type PbMap = BTreeMap<u32, PbVal>;

pub fn pb_u64(map: &PbMap, tag: u32) -> Option<u64> {
    map.get(&tag).and_then(PbVal::as_u64)
}

/// Normalize a 32-bit protobuf integer that may be wire-encoded either as `uint32`
/// (`0..=0xFFFF_FFFF`) or as sign-extended negative `int32` (`0xFFFF_FFFF_8000_0000..=u64::MAX`).
pub fn norm_pb_u32(v: u64) -> Option<u64> {
    if v <= 0xffff_ffff || v >= 0xffff_ffff_8000_0000 {
        Some((v as u32) as u64)
    } else {
        None
    }
}

pub fn pb_bytes(map: &PbMap, tag: u32) -> Option<&[u8]> {
    map.get(&tag).and_then(PbVal::as_bytes)
}

pub fn encode_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push(0x80 | ((n & 0x7F) as u8));
        n >>= 7;
    }
    out.push(n as u8);
}

pub fn pb_message(items: &[(u32, PbVal)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, val) in items {
        match val {
            PbVal::Int(n) => {
                encode_varint((*tag as u64) << 3, &mut out);
                encode_varint(*n, &mut out);
            }
            PbVal::Bytes(b) => {
                encode_varint(((*tag as u64) << 3) | 2, &mut out);
                encode_varint(b.len() as u64, &mut out);
                out.extend_from_slice(b);
            }
        }
    }
    out
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    for shift in (0..64).step_by(7) {
        if *pos >= data.len() {
            bail!("bad_varint");
        }
        let octet = data[*pos];
        *pos += 1;
        if shift == 63 && octet > 1 {
            bail!("bad_varint");
        }
        val |= ((octet & 0x7F) as u64) << shift;
        if octet < 128 {
            return Ok(val);
        }
    }
    bail!("bad_varint")
}

/// Decode all protobuf fields in wire order (preserving repeated tags).
pub fn pb_fields_all(data: &[u8], limit: usize) -> Result<Vec<(u32, PbVal)>> {
    if data.len() > limit {
        bail!("message_size");
    }
    let mut pos = 0;
    let mut result = Vec::new();
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let tag = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        if tag == 0 || tag >= (1 << 29) || result.len() >= 1024 {
            bail!("bad_tag");
        }
        match wire {
            0 => {
                result.push((tag, PbVal::Int(read_varint(data, &mut pos)?)));
            }
            1 | 2 | 5 => {
                let size = match wire {
                    2 => read_varint(data, &mut pos)? as usize,
                    1 => 8,
                    _ => 4,
                };
                if size > data.len() - pos {
                    bail!("field_size");
                }
                result.push((tag, PbVal::Bytes(data[pos..pos + size].to_vec())));
                pos += size;
            }
            _ => bail!("wire_type"),
        }
    }
    Ok(result)
}

pub fn pb_fields_with_limit(data: &[u8], limit: usize) -> Result<PbMap> {
    let all = pb_fields_all(data, limit)?;
    let mut result = BTreeMap::new();
    for (tag, val) in all {
        // Standard Protobuf wire semantics: last occurrence wins for non-repeated fields,
        // tolerating extra/repeated extension fields added by newer HyperOS versions.
        result.insert(tag, val);
    }
    Ok(result)
}

pub fn pb_fields(data: &[u8]) -> Result<PbMap> {
    pb_fields_with_limit(data, MAX_FRAME)
}

/// Decode protobuf fields allowing repeated tag `repeated_tag` up to 1 MiB (multi-file invitations).
pub fn pb_fields_repeated(data: &[u8], repeated_tag: u32, max_repeats: usize) -> Result<(PbMap, Vec<Vec<u8>>)> {
    let all = pb_fields_all(data, 1024 * 1024)?;
    let mut scalars = BTreeMap::new();
    let mut repeated = Vec::new();
    for (tag, val) in all {
        if tag == repeated_tag
            && let PbVal::Bytes(slice) = val
        {
            if repeated.len() >= max_repeats {
                bail!("too_many_entries");
            }
            repeated.push(slice);
        } else {
            scalars.insert(tag, val);
        }
    }
    Ok((scalars, repeated))
}

pub fn envelope(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let inner_tag = if kind == 9 { 2 } else { 1 };
    let body = pb_message(&[(2, PbVal::Bytes(pb_message(&[(inner_tag, PbVal::Bytes(payload.to_vec()))])))]);
    let total = body.len() + 4;
    if total > MAX_FRAME {
        bail!("frame_size");
    }
    let mut frame = Vec::with_capacity(total);
    frame.push(kind);
    frame.push(4);
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn unpack(frame: &[u8]) -> Result<(u8, PbMap)> {
    if frame.len() < 4 {
        bail!("short_frame");
    }
    let kind = frame[0];
    let version = frame[1];
    let size = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    if version != 4 || size != frame.len() || (kind != 9 && kind != 17) {
        bail!("frame_header");
    }
    let outer = pb_fields(&frame[4..])?;
    let body = pb_fields(pb_bytes(&outer, 2).ok_or_else(|| anyhow::anyhow!("missing_body"))?)?;
    let inner_tag = if kind == 9 { 2 } else { 1 };
    let inner = pb_fields(pb_bytes(&body, inner_tag).ok_or_else(|| anyhow::anyhow!("missing_inner"))?)?;
    Ok((kind, inner))
}

#[derive(Debug, Clone, Copy)]
pub struct KcpHeader {
    pub conv: u32,
    pub cmd: u8,
    pub frag: u8,
    pub wnd: u16,
    pub ts: u32,
    pub sn: u32,
    pub una: u32,
    pub len: u32,
}

impl KcpHeader {
    pub fn unpack(buf: &[u8]) -> Result<Self> {
        if buf.len() < KCP_HEADER_LEN {
            bail!("short_segment");
        }
        Ok(Self {
            conv: u32::from_le_bytes(buf[0..4].try_into()?),
            cmd: buf[4],
            frag: buf[5],
            wnd: u16::from_le_bytes(buf[6..8].try_into()?),
            ts: u32::from_le_bytes(buf[8..12].try_into()?),
            sn: u32::from_le_bytes(buf[12..16].try_into()?),
            una: u32::from_le_bytes(buf[16..20].try_into()?),
            len: u32::from_le_bytes(buf[20..24].try_into()?),
        })
    }

    pub fn pack(&self) -> [u8; KCP_HEADER_LEN] {
        let mut out = [0u8; KCP_HEADER_LEN];
        out[0..4].copy_from_slice(&self.conv.to_le_bytes());
        out[4] = self.cmd;
        out[5] = self.frag;
        out[6..8].copy_from_slice(&self.wnd.to_le_bytes());
        out[8..12].copy_from_slice(&self.ts.to_le_bytes());
        out[12..16].copy_from_slice(&self.sn.to_le_bytes());
        out[16..20].copy_from_slice(&self.una.to_le_bytes());
        out[20..24].copy_from_slice(&self.len.to_le_bytes());
        out
    }
}

pub struct Control {
    pub sock: UdpSocket,
    start: Instant,
    send_next: u32,
    recv_next: u32,
    unacked: BTreeMap<u32, (Vec<u8>, Option<Instant>)>,
    pending: BTreeMap<u32, (u8, Vec<u8>)>,
    parts: Vec<u8>,
    remaining: Option<u8>,
    buffer: Vec<u8>,
}

impl Control {
    pub fn new(sock: UdpSocket) -> Self {
        Self {
            sock,
            start: Instant::now(),
            send_next: 0,
            recv_next: 0,
            unacked: BTreeMap::new(),
            pending: BTreeMap::new(),
            parts: Vec::new(),
            remaining: None,
            buffer: Vec::new(),
        }
    }

    async fn send_segment(&self, cmd: u8, sn: u32, ts: u32, data: &[u8]) -> Result<()> {
        let hdr = KcpHeader {
            conv: CONVERSATION,
            cmd,
            frag: 0,
            wnd: 128,
            ts,
            sn,
            una: self.recv_next,
            len: data.len() as u32,
        };
        let mut pkt = Vec::with_capacity(KCP_HEADER_LEN + data.len());
        pkt.extend_from_slice(&hdr.pack());
        pkt.extend_from_slice(data);
        self.sock.send(&pkt).await?;
        Ok(())
    }

    pub async fn input(&mut self, packet: &[u8]) -> Result<()> {
        let mut pos = 0;
        while pos < packet.len() {
            let hdr = KcpHeader::unpack(&packet[pos..])?;
            pos += KCP_HEADER_LEN;
            let size = hdr.len as usize;
            if hdr.conv != CONVERSATION || size > packet.len() - pos || hdr.una > self.send_next {
                bail!("segment_header");
            }
            let data = &packet[pos..pos + size];
            pos += size;
            if !matches!(hdr.cmd, KCP_ACK | KCP_PUSH | KCP_WASK | KCP_WINS)
                || (hdr.cmd != KCP_PUSH && size != 0)
            {
                bail!("segment_command ({})", hdr.cmd);
            }
            self.unacked
                .retain(|&sent, _| !(sent < hdr.una || (hdr.cmd == KCP_ACK && hdr.sn == sent)));
            if hdr.cmd == KCP_WASK {
                let ts = self.start.elapsed().as_millis() as u32;
                let _ = self.send_segment(KCP_WINS, 0, ts, &[]).await;
                continue;
            }
            if hdr.cmd != KCP_PUSH || hdr.sn >= self.recv_next.saturating_add(64) {
                continue;
            }
            if size == 0 || size > 1500 || hdr.frag >= 64 {
                bail!("segment_size ({size})");
            }
            if hdr.sn >= self.recv_next {
                self.pending.entry(hdr.sn).or_insert_with(|| (hdr.frag, data.to_vec()));
            }
            while let Some((left, piece)) = self.pending.remove(&self.recv_next) {
                if let Some(rem) = self.remaining
                    && left != rem
                {
                    bail!("fragment_order");
                }
                self.recv_next = self.recv_next.wrapping_add(1);
                self.parts.extend_from_slice(&piece);
                self.remaining = if left > 0 { Some(left - 1) } else { None };
                if self.parts.len() > MAX_FRAME {
                    bail!("message_size");
                }
                if left == 0 {
                    self.buffer.extend_from_slice(&self.parts);
                    self.parts.clear();
                    if self.buffer.len() > MAX_FRAME * 2 {
                        bail!("buffer_full");
                    }
                }
            }
            self.send_segment(KCP_ACK, hdr.sn, hdr.ts, &[]).await?;
        }
        Ok(())
    }

    pub async fn write(&mut self, frame: &[u8]) -> Result<()> {
        if frame.is_empty() || frame.len() > 1100 || self.unacked.len() >= 16 {
            bail!("request_size");
        }
        let sn = self.send_next;
        self.send_next = self.send_next.wrapping_add(1);
        self.unacked.insert(sn, (frame.to_vec(), None));
        self.flush().await
    }

    pub async fn flush(&mut self) -> Result<()> {
        let now = Instant::now();
        let ts = now.duration_since(self.start).as_millis() as u32;
        let due: Vec<(u32, Vec<u8>)> = self
            .unacked
            .iter()
            .filter(|(_, (_, retry))| retry.map(|r| now >= r).unwrap_or(true))
            .map(|(&sn, (frame, _))| (sn, frame.clone()))
            .collect();
        for (sn, frame) in due {
            self.send_segment(KCP_PUSH, sn, ts, &frame).await?;
            if let Some(entry) = self.unacked.get_mut(&sn) {
                entry.1 = Some(now + Duration::from_millis(350));
            }
        }
        Ok(())
    }

    pub async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let mut pkt_buf = vec![0u8; 65535];
        tokio::time::timeout(timeout, async {
            loop {
                if self.buffer.len() >= 4 {
                    let size = u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize;
                    if size < 4 {
                        bail!("invalid_length");
                    }
                    if self.buffer.len() >= size {
                        let reply: Vec<u8> = self.buffer.drain(..size).collect();
                        if reply[0] == 9 {
                            let (_, physical) = unpack(&reply)?;
                            if pb_u64(&physical, 2) == Some(4)
                                && let Some(hb) = pb_bytes(&physical, 6)
                            {
                                let pong = envelope(
                                    9,
                                    &pb_message(&[(2, PbVal::Int(5)), (7, PbVal::Bytes(hb.to_vec()))]),
                                )?;
                                self.write(&pong).await?;
                                continue;
                            }
                        }
                        return Ok(reply);
                    }
                }
                self.flush().await?;
                match tokio::time::timeout(Duration::from_millis(350), self.sock.recv(&mut pkt_buf)).await {
                    Ok(Ok(n)) => self.input(&pkt_buf[..n]).await?,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => continue,
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("control_timeout"))?
    }

    pub fn drain_buffer(&mut self, n: usize) {
        let take = n.min(self.buffer.len());
        self.buffer.drain(..take);
    }

    pub fn unacked_len(&self) -> usize {
        self.unacked.len()
    }

    pub async fn pump_acks(&mut self) -> Result<()> {
        self.flush().await?;
        let mut pkt_buf = vec![0u8; 65535];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(350), self.sock.recv(&mut pkt_buf)).await
        {
            self.input(&pkt_buf[..n]).await?;
        }
        Ok(())
    }

    /// Non-blockingly process any pending UDP packets and answer physical heartbeats (`kind=9, type=4`)
    /// without consuming non-heartbeat frames (used during large TCP file sends).
    pub async fn poll_heartbeats(&mut self) -> Result<()> {
        let mut pkt_buf = [0u8; 4096];
        for _ in 0..8 {
            match self.sock.try_recv(&mut pkt_buf) {
                Ok(n) if n > 0 => {
                    self.input(&pkt_buf[..n]).await?;
                }
                _ => break,
            }
        }
        while self.buffer.len() >= 4 {
            let size = u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize;
            if size < 4 || self.buffer.len() < size {
                break;
            }
            if self.buffer[0] != 9 {
                break;
            }
            let frame = self.buffer[..size].to_vec();
            let Ok((_, physical)) = unpack(&frame) else {
                break;
            };
            if pb_u64(&physical, 2) == Some(4)
                && let Some(hb) = pb_bytes(&physical, 6)
            {
                self.buffer.drain(..size);
                let pong = envelope(
                    9,
                    &pb_message(&[(2, PbVal::Int(5)), (7, PbVal::Bytes(hb.to_vec()))]),
                )?;
                self.write(&pong).await?;
            } else {
                break;
            }
        }
        self.flush().await
    }

    pub async fn drain_unacked(&mut self, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            while !self.unacked.is_empty() {
                self.pump_acks().await?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("drain_timeout"))?
    }

    pub async fn exchange(&mut self, frame: &[u8]) -> Result<(u8, PbMap)> {
        self.write(frame).await?;
        let reply = self.read(Duration::from_secs(5)).await?;
        unpack(&reply)
    }
}
