// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Pure-Rust mDNS discovery & responder for Xiaomi Share (`_lyra-mdns._udp.local.`).
//!
//! Wire format ported from GPL-3.0 upstream `TakeruF/androp`.

use crate::net::LanInterface;
use anyhow::{Context, Result};
use base64::Engine;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use tokio::net::UdpSocket;

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
const SERVICE_LABELS: &[&[u8]] = &[b"_lyra-mdns", b"_udp", b"local"];

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_PTR: u16 = 12;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_SRV: u16 = 33;
const DNS_TYPE_ANY: u16 = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LyraCandidate {
    pub medium: u16,
    pub host: Ipv4Addr,
    pub port: u16,
    pub interface: String,
    pub ttl: u32,
    pub peer_id: String,
    pub name: String,
    pub kind: String,
    pub instance_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LyraWithdrawal {
    pub instance_hex: String,
    pub host: Ipv4Addr,
    pub interface: String,
    pub kind: String,
    pub medium: u16,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LyraMdnsEvent {
    Candidate(LyraCandidate),
    Withdrawal(LyraWithdrawal),
}

/// Truncate UTF-8 display name to at most 15 bytes on a valid char boundary (Lyra AppData limit).
pub fn truncate_lyra_label(name: &str) -> Vec<u8> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return b"LinDrop".to_vec();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 15 {
        return bytes.to_vec();
    }
    let mut end = 15;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 {
        b"LinDrop".to_vec()
    } else {
        bytes[..end].to_vec()
    }
}

pub fn build_appdata(ident: [u8; 4], port: u16, label: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(16 + label.len());
    data.extend_from_slice(&[0x00, 0x00, 21]);
    data.extend_from_slice(&ident);
    data.extend_from_slice(&[1, 1, 128, 2, label.len() as u8]);
    data.extend_from_slice(label);
    data.extend_from_slice(&[10, 3, 1]);
    data.extend_from_slice(&port.to_be_bytes());
    data
}

fn encode_dns_name(labels: &[&[u8]], out: &mut Vec<u8>) {
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
}

fn push_rr(out: &mut Vec<u8>, name: &[&[u8]], rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) {
    encode_dns_name(name, out);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&rclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// Build an mDNS PTR query for `_lyra-mdns._udp.local.`.
pub fn build_ptr_query() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_dns_name(SERVICE_LABELS, &mut pkt);
    pkt.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

pub fn mdns_host_label(ident: [u8; 4]) -> String {
    format!("lindrop-{}", hex::encode(ident))
}

/// Build an mDNS response packet advertising our Lyra receiver (set `ttl = 0` for goodbye).
pub fn build_advertisement_packet(
    ident: [u8; 4],
    lan_ip: Ipv4Addr,
    port: u16,
    label: &[u8],
    ttl: u32,
) -> Vec<u8> {
    let inst_upper = hex::encode_upper(ident);
    let host_label = mdns_host_label(ident);
    let inst_name: [&[u8]; 4] = [inst_upper.as_bytes(), b"_lyra-mdns", b"_udp", b"local"];
    let host_name: [&[u8]; 2] = [host_label.as_bytes(), b"local"];

    let mut pkt = Vec::with_capacity(384);
    // QR=1, AA=1 (0x8400), QDCOUNT=0, ANCOUNT=4, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);

    // 1. PTR _lyra-mdns._udp.local. -> <IDENT>._lyra-mdns._udp.local.
    let mut ptr_rdata = Vec::with_capacity(48);
    encode_dns_name(&inst_name, &mut ptr_rdata);
    push_rr(&mut pkt, SERVICE_LABELS, DNS_TYPE_PTR, 0x0001, ttl, &ptr_rdata);

    // 2. SRV <IDENT>._lyra-mdns._udp.local. -> priority=0 weight=0 port host.local.
    let mut srv_rdata = Vec::with_capacity(48);
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&host_name, &mut srv_rdata);
    push_rr(&mut pkt, &inst_name, DNS_TYPE_SRV, 0x8001, ttl, &srv_rdata);

    // 3. TXT <IDENT>._lyra-mdns._udp.local. -> AppData=..., MediumType=128, CH=0
    let appdata = build_appdata(ident, port, label);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&appdata);
    let rows = [format!("AppData={b64}"), "MediumType=128".to_string(), "CH=0".to_string()];
    let mut txt_rdata = Vec::with_capacity(128);
    for row in &rows {
        let b = row.as_bytes();
        txt_rdata.push(b.len() as u8);
        txt_rdata.extend_from_slice(b);
    }
    push_rr(&mut pkt, &inst_name, DNS_TYPE_TXT, 0x8001, ttl, &txt_rdata);

    // 4. A <host>.local. -> lan_ip
    push_rr(&mut pkt, &host_name, DNS_TYPE_A, 0x8001, ttl, &lan_ip.octets());

    pkt
}

fn decode_dns_name(raw: &[u8], mut pos: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut end_pos = None;
    let mut jumps = 0u8;
    loop {
        if pos >= raw.len() {
            return None;
        }
        let len = raw[pos];
        if len == 0 {
            let next = pos + 1;
            return Some((labels, end_pos.unwrap_or(next)));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= raw.len() || jumps >= 16 {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (raw[pos + 1] as usize);
            if ptr >= raw.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
        } else if (len & 0xC0) != 0 {
            return None;
        } else {
            pos += 1;
            let n = len as usize;
            if pos + n > raw.len() || labels.len() >= 64 {
                return None;
            }
            labels.push(raw[pos..pos + n].to_vec());
            pos += n;
        }
    }
}

fn has_service_suffix(labels: &[Vec<u8>]) -> bool {
    if labels.len() < 3 {
        return false;
    }
    let tail = &labels[labels.len() - 3..];
    tail[0].eq_ignore_ascii_case(b"_lyra-mdns")
        && tail[1].eq_ignore_ascii_case(b"_udp")
        && tail[2].eq_ignore_ascii_case(b"local")
}

/// Check if `raw` is an mDNS query for `_lyra-mdns._udp.local.` (or our `<host>.local.` A record).
/// Returns `Some(wants_unicast)` where `wants_unicast` reflects the RFC 6762 QU bit (`0x8000`).
pub fn match_lyra_query(raw: &[u8], our_host: Option<&str>) -> Option<bool> {
    if raw.len() < 12 || raw.len() > 9000 {
        return None;
    }
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    if (flags & 0x8000) != 0 || (flags & 0x7800) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    let mut pos = 12;
    let mut matched = false;
    let mut wants_unicast = false;
    for _ in 0..qdcount {
        let (labels, next) = decode_dns_name(raw, pos)?;
        if next + 4 > raw.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([raw[next], raw[next + 1]]);
        let qclass = u16::from_be_bytes([raw[next + 2], raw[next + 3]]);
        pos = next + 4;
        let is_service = has_service_suffix(&labels)
            && matches!(qtype, DNS_TYPE_PTR | DNS_TYPE_TXT | DNS_TYPE_SRV | DNS_TYPE_ANY);
        let is_our_host = our_host.is_some_and(|h| {
            labels.len() == 2
                && labels[0].eq_ignore_ascii_case(h.as_bytes())
                && labels[1].eq_ignore_ascii_case(b"local")
                && matches!(qtype, DNS_TYPE_A | DNS_TYPE_ANY)
        });
        if is_service || is_our_host {
            matched = true;
            if (qclass & 0x8000) != 0 {
                wants_unicast = true;
            }
        }
    }
    matched.then_some(wants_unicast)
}

/// Returns true if `raw` is an mDNS query asking for `_lyra-mdns._udp.local.` (or an instance under it).
pub fn is_lyra_query(raw: &[u8]) -> bool {
    match_lyra_query(raw, None).is_some()
}

fn parse_txt_strings(rdata: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < rdata.len() {
        let n = rdata[pos] as usize;
        pos += 1;
        if pos + n > rdata.len() {
            return None;
        }
        out.push(&rdata[pos..pos + n]);
        pos += n;
    }
    Some(out)
}

fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn parse_single_txt(
    instance: &[u8],
    strings: &[&[u8]],
    ttl: u32,
    src: SocketAddrV4,
    lan: &LanInterface,
) -> Option<(LyraMdnsEvent, bool)> {
    if ttl > 0x7fff_ffff || src.port() != MDNS_PORT {
        return None;
    }
    let ip = *src.ip();
    if !is_rfc1918(ip) || !lan.contains(ip) || ip == lan.address {
        return None;
    }
    let mut fields: HashMap<Vec<u8>, &[u8]> = HashMap::new();
    for item in strings {
        let Some(eq) = item.iter().position(|&b| b == b'=') else {
            continue;
        };
        let key = item[..eq].to_ascii_lowercase();
        if key == b"appdata" || key == b"mediumtype" {
            if fields.contains_key(&key) {
                return None;
            }
            let val = item[eq + 1..].strip_suffix(b"\0").unwrap_or(&item[eq + 1..]);
            fields.insert(key, val);
        }
    }
    let medium_bytes = *fields.get(b"mediumtype".as_slice())?;
    let medium: u16 = match medium_bytes {
        b"128" => 128,
        b"256" => 256,
        _ => return None,
    };
    let encoded = *fields.get(b"appdata".as_slice())?;
    if encoded.is_empty() || encoded.len() > 1024 {
        return None;
    }
    let mut padded = encoded.to_vec();
    while !padded.len().is_multiple_of(4) {
        padded.push(b'=');
    }
    let body = base64::engine::general_purpose::STANDARD.decode(&padded).ok()?;
    let canonical = base64::engine::general_purpose::STANDARD.encode(&body);
    let canon_no_pad = canonical.trim_end_matches('=').as_bytes();
    let enc_no_pad = encoded.strip_suffix(b"==").or_else(|| encoded.strip_suffix(b"=")).unwrap_or(encoded);
    if body.len() < 7 || canon_no_pad != enc_no_pad {
        return None;
    }
    let kind = match body[2] {
        1 => "phone",
        2 => "tablet",
        _ => return None,
    };
    let inst_lower = String::from_utf8_lossy(instance).to_ascii_lowercase();
    if inst_lower != hex::encode(&body[3..7]) {
        return None;
    }

    let flags = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 7usize;
    if (flags & 1) != 0 { pos += 2; }
    if (flags & 2) != 0 { pos += 2; }
    if (flags & 4) != 0 { pos += 3; }

    let mut share: Option<bool> = None;
    let mut port: Option<u16> = None;
    let mut label: Option<&[u8]> = None;
    while pos < body.len() {
        if pos + 2 > body.len() {
            return None;
        }
        let tag = body[pos];
        let size = body[pos + 1] as usize;
        pos += 2;
        if pos + size > body.len() {
            return None;
        }
        let data = &body[pos..pos + size];
        pos += size;
        match tag {
            1 => {
                if share.is_some() || !(1..=4).contains(&size) {
                    return None;
                }
                share = Some((data[size - 1] & 0x80) != 0);
            }
            2 => {
                if label.is_some() || size == 0 {
                    return None;
                }
                label = Some(data);
            }
            10 => {
                if port.is_some() || size < 3 || (data[0] & 1) == 0 {
                    return None;
                }
                port = Some(u16::from_be_bytes([data[1], data[2]]));
            }
            _ => {}
        }
    }
    let (Some(share), Some(port)) = (share, port) else {
        return None;
    };
    if port < 1024 {
        return None;
    }
    if ttl == 0 || !share {
        if encoded == canonical.as_bytes() || encoded == canon_no_pad {
            return Some((
                LyraMdnsEvent::Withdrawal(LyraWithdrawal {
                    instance_hex: inst_lower,
                    host: ip,
                    interface: lan.name.clone(),
                    kind: kind.to_string(),
                    medium,
                    port,
                }),
                !share,
            ));
        }
        return None;
    }

    let name = if let Some(raw_label) = label
        && (flags & 8) == 0
    {
        String::from_utf8_lossy(raw_label)
            .chars()
            .filter(|c| !c.is_control() && (*c == ' ' || !c.is_whitespace()))
            .collect::<String>()
            .trim()
            .chars()
            .take(64)
            .collect::<String>()
    } else {
        String::new()
    };

    let mut material = Vec::new();
    if kind == "tablet" {
        material.extend_from_slice(b"tablet|");
    }
    material.extend_from_slice(inst_lower.as_bytes());
    material.push(b'|');
    material.extend_from_slice(&ip.octets());
    material.push(b'|');
    material.extend_from_slice(&port.to_be_bytes());
    material.push(b'|');
    material.extend_from_slice(lan.name.as_bytes());
    material.push(b'|');
    material.extend_from_slice(medium_bytes);
    material.push(b'|');
    material.extend_from_slice(name.as_bytes());
    let peer_id = format!("lyra:{}", hex::encode(Sha256::digest(&material)));

    Some((
        LyraMdnsEvent::Candidate(LyraCandidate {
            medium,
            host: ip,
            port,
            interface: lan.name.clone(),
            ttl,
            peer_id,
            name: if name.is_empty() {
                if kind == "tablet" { "小米平板".into() } else { "小米手机".into() }
            } else {
                name
            },
            kind: kind.to_string(),
            instance_hex: inst_lower,
        }),
        false,
    ))
}

type RouteKey = (String, Ipv4Addr, String, String, u16, u16);

fn route_key(ev: &LyraMdnsEvent) -> RouteKey {
    match ev {
        LyraMdnsEvent::Candidate(c) => (c.instance_hex.clone(), c.host, c.interface.clone(), c.kind.clone(), c.medium, c.port),
        LyraMdnsEvent::Withdrawal(w) => (w.instance_hex.clone(), w.host, w.interface.clone(), w.kind.clone(), w.medium, w.port),
    }
}

/// Parse mDNS response packets into validated Lyra candidates and withdrawals.
pub fn parse_mdns_events(raw: &[u8], src: SocketAddrV4, lan: &LanInterface) -> Vec<LyraMdnsEvent> {
    if raw.len() < 12 || raw.len() > 9000 || src.port() != MDNS_PORT {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    // Require QR=1, TC=0, opcode=0, rcode=0
    if (flags & 0x8000) == 0 || (flags & 0x0200) != 0 || (flags & 0x7800) != 0 || (flags & 0x000F) != 0 {
        return Vec::new();
    }
    let qd = u16::from_be_bytes([raw[4], raw[5]]);
    let an = u16::from_be_bytes([raw[6], raw[7]]);
    let ns = u16::from_be_bytes([raw[8], raw[9]]);
    let ar = u16::from_be_bytes([raw[10], raw[11]]);

    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, next)) = decode_dns_name(raw, pos) else { return Vec::new(); };
        if next + 4 > raw.len() { return Vec::new(); }
        pos = next + 4;
    }

    let mut events = Vec::new();
    for (count, relevant) in [(an, true), (ns, false), (ar, true)] {
        for _ in 0..count {
            let Some((labels, next)) = decode_dns_name(raw, pos) else { return Vec::new(); };
            if next + 10 > raw.len() { return Vec::new(); }
            let rtype = u16::from_be_bytes([raw[next], raw[next + 1]]);
            let rclass = u16::from_be_bytes([raw[next + 2], raw[next + 3]]);
            let ttl = u32::from_be_bytes([raw[next + 4], raw[next + 5], raw[next + 6], raw[next + 7]]);
            let rdlen = u16::from_be_bytes([raw[next + 8], raw[next + 9]]) as usize;
            let rdata_start = next + 10;
            if rdata_start + rdlen > raw.len() { return Vec::new(); }
            let rdata = &raw[rdata_start..rdata_start + rdlen];
            pos = rdata_start + rdlen;

            if relevant
                && rtype == DNS_TYPE_TXT
                && (rclass == 1 || rclass == 0x8001)
                && labels.len() == 4
                && has_service_suffix(&labels)
                && let Some(strings) = parse_txt_strings(rdata)
                && let Some(parsed) = parse_single_txt(&labels[0], &strings, ttl, src, lan)
            {
                events.push(parsed);
            }
        }
    }

    let disabled: HashSet<RouteKey> = events
        .iter()
        .filter(|(_, off)| *off)
        .map(|(ev, _)| route_key(ev))
        .collect();
    let advertised: HashSet<RouteKey> = events
        .iter()
        .filter(|(ev, _)| matches!(ev, LyraMdnsEvent::Candidate(_)))
        .map(|(ev, _)| route_key(ev))
        .collect();

    let mut out = Vec::new();
    for (ev, sharing_off) in events {
        let rk = route_key(&ev);
        match ev {
            LyraMdnsEvent::Candidate(_) => {
                if !disabled.contains(&rk) {
                    out.push(ev);
                }
            }
            LyraMdnsEvent::Withdrawal(_) => {
                if sharing_off || (!advertised.contains(&rk) && !disabled.contains(&rk)) {
                    out.push(ev);
                }
            }
        }
    }
    out
}

/// Bind an mDNS UDP 5353 multicast socket on `lan` that coexists with `avahi-daemon`.
pub fn bind_mdns_socket(lan: &LanInterface) -> Result<UdpSocket> {
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT));
    let try_bind = |reuse_port: bool| -> Result<Socket> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        if reuse_port {
            let _ = sock.set_reuse_port(true);
        }
        sock.bind(&bind_addr.into())?;
        Ok(sock)
    };
    let sock = try_bind(false)
        .or_else(|_| try_bind(true))
        .context("bind mDNS UDP 5353")?;
    sock.join_multicast_v4(&MDNS_ADDR, &lan.address)
        .with_context(|| format!("join mDNS multicast on {}", lan.address))?;
    let _ = sock.set_multicast_if_v4(&lan.address);
    let _ = sock.set_multicast_ttl_v4(255);
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).context("convert mDNS socket to tokio")
}

/// Bind a companion mDNS UDP 5353 socket explicitly bound to `lan.address:5353`.
///
/// Using an explicit LAN source IP (instead of `0.0.0.0`) prevents VPN/proxy TUN policy rules
/// (such as Clash/Mihomo `from 0.0.0.0 iif lo lookup 2022`) from hijacking outgoing `224.0.0.251`
/// multicast packets into a virtual TUN interface, and also captures unicast mDNS replies.
pub fn bind_mdns_tx_socket(lan: &LanInterface) -> Result<UdpSocket> {
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(lan.address, MDNS_PORT));
    let try_bind = |reuse_port: bool| -> Result<Socket> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        if reuse_port {
            let _ = sock.set_reuse_port(true);
        }
        sock.bind(&bind_addr.into())?;
        Ok(sock)
    };
    let sock = try_bind(false)
        .or_else(|_| try_bind(true))
        .with_context(|| format!("bind mDNS TX {}:{}", lan.address, MDNS_PORT))?;
    let _ = sock.set_multicast_if_v4(&lan.address);
    let _ = sock.set_multicast_ttl_v4(255);
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).context("convert mDNS TX socket to tokio")
}
