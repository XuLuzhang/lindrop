// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! CoAP UDP 5684 LAN discovery for Huawei Share (HarmonyOS 5/6/7).

use crate::net::LanInterface;
use anyhow::{Context, Result, bail};
use rand::Rng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use tokio::net::UdpSocket;

pub const HUAWEI_DISCOVERY_PORT: u16 = 5684;
pub const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
const SHARE_CAPABILITY: u64 = 256;

#[derive(Debug, Clone)]
pub struct DiscoveredHuaweiPeer {
    pub id: String,
    pub host: Ipv4Addr,
    pub port: u16,
    pub name: String,
    pub brand: String,
    pub kind: String,
    pub confirmable: bool,
    pub message_id: [u8; 2],
}

pub fn build_advertisement(
    local_ip: Ipv4Addr,
    tcp_port: u16,
    identity: &str,
    device_name: &str,
    discovering: bool,
) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let seq_no: u16 = rng.gen_range(0..=u16::MAX);
    let truncated_name: String = device_name.chars().take(60).collect();
    let dev_id = serde_json::json!({ "UDID": identity }).to_string();

    let mut obj = serde_json::json!({
        "deviceId": dev_id,
        "devicename": truncated_name,
        "type": 12,
        "hicomversion": "",
        "mode": if discovering { 1 } else { 10 },
        "deviceHash": "",
        "serviceData": format!("port:{tcp_port},"),
        "extendServiceData": "osType:2,nbVer:9,rssi:-58,abl:8",
        "wlanIp": local_ip.to_string(),
        "capabilityBitmap": [256],
        "bType": 5,
        "seqNo": seq_no
    });
    if discovering {
        obj["coapUri"] = Value::String(format!("coap://{local_ip}:{HUAWEI_DISCOVERY_PORT}/device_discover"));
    }

    let mut token = [0u8; 4];
    rng.fill(&mut token);

    let mut packet = Vec::with_capacity(256);
    packet.extend_from_slice(&[0x42, 0x02]);
    packet.extend_from_slice(&token);
    packet.extend_from_slice(b"\xbd\x02device_discover\x11\x32\xff");
    packet.extend_from_slice(obj.to_string().as_bytes());
    packet
}

pub fn build_coap_ack(message_id: [u8; 2]) -> [u8; 4] {
    [0x60, 0x00, message_id[0], message_id[1]]
}

pub fn decode_advertisement(data: &[u8], host: Ipv4Addr, lan: &LanInterface) -> Result<DiscoveredHuaweiPeer> {
    if !lan.contains(host) || host == lan.address {
        bail!("discovery source not on selected LAN");
    }
    if data.len() < 4 || data.len() > 8192 || (data[0] >> 6) != 1 || (data[0] & 15) > 8 {
        bail!("invalid CoAP header");
    }
    let message_type = (data[0] >> 4) & 3;
    let token_size = (data[0] & 15) as usize;
    let confirmable = message_type == 0;
    if !matches!(message_type, 0 | 1) || data[1] != 2 || 4 + token_size > data.len() {
        bail!("unsupported discovery message");
    }
    let msg_id = [data[2], data[3]];

    let mut offset = 4 + token_size;
    let mut opt_num = 0usize;
    let mut options: HashMap<usize, &[u8]> = HashMap::new();

    let mut opt_count = 0usize;
    while offset < data.len() && data[offset] != 0xFF {
        let initial = data[offset];
        offset += 1;
        let delta = read_coap_ext(initial >> 4, data, &mut offset)?;
        let length = read_coap_ext(initial & 15, data, &mut offset)?;
        opt_num += delta;
        opt_count += 1;
        if offset + length > data.len() || opt_count > 32 {
            bail!("truncated discovery option");
        }
        options.entry(opt_num).or_insert(&data[offset..offset + length]);
        offset += length;
    }

    if options.get(&11).copied() != Some(b"device_discover".as_slice())
        || offset >= data.len().saturating_sub(1)
    {
        bail!("unsupported discovery resource");
    }
    if let Some(&fmt) = options.get(&12)
        && fmt != b"2"
        && fmt != [0x00, 0x32]
    {
        bail!("unsupported CoAP content format");
    }

    let mut payload = &data[offset + 1..];
    while payload.ends_with(&[0]) {
        payload = &payload[..payload.len() - 1];
    }
    let val: Value = serde_json::from_slice(payload).context("parse discovery JSON")?;
    let obj = val.as_object().context("discovery JSON must be object")?;

    if obj.get("wlanIp").and_then(Value::as_str) != Some(host.to_string().as_str())
        || obj.get("bType").and_then(Value::as_u64) != Some(5)
    {
        bail!("discovery address or business mismatch");
    }

    let kind = match obj.get("type").and_then(Value::as_u64) {
        Some(12 | 2607) => "computer",
        Some(14) => "phone",
        Some(17) => "tablet",
        Some(156) => "tv",
        _ => "unknown",
    };

    let caps = obj
        .get("capabilityBitmap")
        .and_then(Value::as_array)
        .context("missing capabilityBitmap")?;
    let cap0 = caps.first().and_then(Value::as_u64).unwrap_or(0);
    let mode = obj.get("mode").and_then(Value::as_u64).unwrap_or(999);
    if caps.is_empty()
        || caps.len() > 8
        || !((cap0 & SHARE_CAPABILITY) != 0 || matches!(kind, "phone" | "tablet"))
        || !matches!(mode, 0 | 1 | 2 | 10)
    {
        bail!("not a Huawei Share discovery record");
    }

    let service = obj
        .get("serviceData")
        .and_then(Value::as_str)
        .context("invalid discovery serviceData")?;
    let raw_ports: Vec<&str> = service
        .split(',')
        .map(str::trim)
        .filter_map(|item| item.strip_prefix("port:"))
        .map(str::trim)
        .collect();
    if raw_ports.len() != 1 {
        bail!("invalid or ambiguous discovery port");
    }
    let port: u16 = raw_ports[0]
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .context("invalid discovery port number")?;

    let identity = obj
        .get("deviceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .context("invalid discovery deviceId")?;
    let raw_name = obj
        .get("devicename")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let name = if raw_name.is_empty() { "Huawei" } else { raw_name };
    if name.chars().count() > 100 || name.len() > 400 || name.chars().any(|c| (c as u32) < 32) {
        bail!("invalid discovery devicename");
    }

    let mut hasher = Sha256::new();
    hasher.update(host.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(identity.as_bytes());
    let id = format!("huawei:{}", hex::encode(hasher.finalize()));

    let ext = obj.get("extendServiceData").and_then(Value::as_str).unwrap_or("");
    let is_apple_compat = kind == "computer"
        && ext
            .split(',')
            .filter_map(|kv| kv.split_once(':'))
            .any(|(k, v)| k == "osType" && v == "2");
    let brand = if is_apple_compat { "Linux/Mac" } else { "Huawei" };

    Ok(DiscoveredHuaweiPeer {
        id,
        host,
        port,
        name: name.to_string(),
        brand: brand.to_string(),
        kind: kind.to_string(),
        confirmable,
        message_id: msg_id,
    })
}

fn read_coap_ext(nibble: u8, data: &[u8], offset: &mut usize) -> Result<usize> {
    match nibble {
        0..=12 => Ok(nibble as usize),
        13 => {
            if *offset >= data.len() {
                bail!("truncated CoAP ext8");
            }
            let v = data[*offset] as usize + 13;
            *offset += 1;
            Ok(v)
        }
        14 => {
            if *offset + 2 > data.len() {
                bail!("truncated CoAP ext16");
            }
            let v = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as usize + 269;
            *offset += 2;
            Ok(v)
        }
        _ => bail!("invalid CoAP option nibble"),
    }
}

pub fn bind_discovery_socket(lan: &LanInterface) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, HUAWEI_DISCOVERY_PORT).into())
        .context("bind UDP 5684")?;
    let _ = sock.join_multicast_v4(&MULTICAST_ADDR, &lan.address);
    let _ = sock.set_multicast_if_v4(&lan.address);
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).context("wrap tokio UdpSocket")
}

/// Bind a companion CoAP TX socket on `lan.address:5684` so outgoing `224.0.0.1` multicast
/// uses an explicit LAN source IP and bypasses VPN/Clash TUN policy routing (`from 0.0.0.0`).
pub fn bind_discovery_tx_socket(lan: &LanInterface) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.bind(&SocketAddrV4::new(lan.address, HUAWEI_DISCOVERY_PORT).into())
        .with_context(|| format!("bind CoAP TX {}:{}", lan.address, HUAWEI_DISCOVERY_PORT))?;
    let _ = sock.set_multicast_if_v4(&lan.address);
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock).context("wrap tokio CoAP TX UdpSocket")
}

pub async fn send_broadcast_and_multicast(sock: &UdpSocket, lan: &LanInterface, packet: &[u8]) {
    let bcast = SocketAddr::V4(SocketAddrV4::new(lan.broadcast_addr(), HUAWEI_DISCOVERY_PORT));
    let mcast = SocketAddr::V4(SocketAddrV4::new(MULTICAST_ADDR, HUAWEI_DISCOVERY_PORT));
    let _ = sock.send_to(packet, bcast).await;
    let _ = sock.send_to(packet, mcast).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coap_advertisement_roundtrip() {
        let lan = LanInterface {
            name: "eno1".into(),
            address: Ipv4Addr::new(192, 168, 2, 254),
            netmask: Ipv4Addr::new(255, 255, 254, 0),
        };
        let pkt = build_advertisement(Ipv4Addr::new(192, 168, 2, 88), 41234, "AABBCCDDEEFF", "Pura 70", false);
        let peer = decode_advertisement(&pkt, Ipv4Addr::new(192, 168, 2, 88), &lan).unwrap();
        assert_eq!(peer.name, "Pura 70");
        assert_eq!(peer.port, 41234);
        assert_eq!(peer.host, Ipv4Addr::new(192, 168, 2, 88));
        assert!(peer.id.starts_with("huawei:"));
    }
}
