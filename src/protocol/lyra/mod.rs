// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

//! Xiaomi Share (HyperOS / MIUI Lyra) LAN protocol module.
//!
//! Pure-Rust implementation (mDNS + KCP + P-256 ECDH + HKDF-SHA256 + AES-GCM Express),
//! ported from GPL-3.0 upstream `TakeruF/androp`.

pub mod control;
pub mod express;
pub mod mdns;
pub mod receive;
pub mod send;
pub mod session;

#[cfg(test)]
mod tests {
    use super::control::{Control, PbVal, pb_message};
    use super::express::{
        business, choice, encode_block, node, number, offset, parse_express, read_block, val_bytes,
        val_u32,
    };
    use super::mdns::{
        LyraMdnsEvent, build_advertisement_packet, build_ptr_query, is_lyra_query,
        parse_mdns_events, truncate_lyra_label,
    };
    use super::receive::receive_lyra_session;
    use super::session::{APP_ID, Agreement, Session, aes256_gcm_decrypt, aes256_gcm_encrypt};
    use crate::net::LanInterface;
    use base64::Engine;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpStream, UdpSocket};

    #[test]
    fn mdns_query_and_phone_discovery_roundtrip() {
        let query = build_ptr_query();
        assert!(is_lyra_query(&query));

        let lan = LanInterface {
            name: "eth0".into(),
            address: Ipv4Addr::new(192, 168, 2, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
        };
        let ident = [0xAA, 0xBB, 0xCC, 0xDD];
        let pc_pkt = build_advertisement_packet(ident, lan.address, 43210, b"MyLinux", 120);
        assert!(!is_lyra_query(&pc_pkt));

        // Craft a Xiaomi phone TXT packet (device_kind=1, share=0x80, label="Xiaomi 15", port=45678)
        let mut phone_app = vec![0x00, 0x00, 1];
        phone_app.extend_from_slice(&ident);
        phone_app.extend_from_slice(&[1, 1, 0x80, 2, 9]);
        phone_app.extend_from_slice(b"Xiaomi 15");
        phone_app.extend_from_slice(&[10, 3, 1]);
        phone_app.extend_from_slice(&45678u16.to_be_bytes());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&phone_app);
        let rows = [format!("AppData={b64}"), "MediumType=128".into()];
        let mut txt = Vec::new();
        for r in &rows {
            txt.push(r.len() as u8);
            txt.extend_from_slice(r.as_bytes());
        }
        let mut pkt = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let inst = hex::encode_upper(ident);
        for l in [inst.as_bytes(), b"_lyra-mdns", b"_udp", b"local"] {
            pkt.push(l.len() as u8);
            pkt.extend_from_slice(l);
        }
        pkt.push(0);
        pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
        pkt.extend_from_slice(&0x8001u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&txt);

        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 2, 55), 5353);
        let events = parse_mdns_events(&pkt, src, &lan);
        assert_eq!(events.len(), 1);
        match &events[0] {
            LyraMdnsEvent::Candidate(c) => {
                assert_eq!(c.name, "Xiaomi 15");
                assert_eq!(c.kind, "phone");
                assert_eq!(c.port, 45678);
                assert_eq!(c.medium, 128);
                assert!(c.peer_id.starts_with("lyra:"));
            }
            _ => panic!("expected Candidate"),
        }

        // Verify label truncation preserves UTF-8 char boundaries
        assert!(truncate_lyra_label("这是一台很长的银河麒麟电脑").len() <= 15);
        // Verify protobuf signed int32 sign-extension normalization (Xiaomi HyperOS conn IDs with bit 31 set)
        assert_eq!(super::control::norm_pb_u32(3916719190), Some(3916719190));
        assert_eq!(super::control::norm_pb_u32(18446744073331303510), Some(3916719190));
        assert_eq!(super::control::norm_pb_u32(0x1_0000_0000), None);
        // Verify RFC 6762 QU-bit detection on mDNS queries
        let mut qu_query = build_ptr_query();
        let n = qu_query.len();
        qu_query[n - 2] = 0x80; // set QU bit
        assert_eq!(super::mdns::match_lyra_query(&qu_query, None), Some(true));
        // Verify repeated/extra protobuf tags are tolerated (HyperOS forward compatibility)
        let dup_pb = pb_message(&[
            (1, PbVal::Int(1)),
            (99, PbVal::Bytes(b"ext1".to_vec())),
            (99, PbVal::Bytes(b"ext2".to_vec())),
            (2, PbVal::Int(42)),
        ]);
        let parsed = super::control::pb_fields(&dup_pb).unwrap();
        assert_eq!(super::control::pb_u64(&parsed, 2), Some(42));
    }

    #[test]
    fn p256_ecdh_and_block_roundtrip() {
        let init = Agreement::new();
        let resp = Agreement::new();
        let k_resp = resp.finish(&init.offer(false), true).unwrap();
        let k_init = init.finish(&resp.offer(true), false).unwrap();
        assert_eq!(k_init, k_resp);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let key = [0x42u8; 16];
            let payload = b"hello xiaomi lyra!";
            let wire = encode_block(&key, 0, payload, 1).unwrap();
            let mut cursor = std::io::Cursor::new(wire);
            let dec = read_block(&mut cursor, &key, 1, 0, payload.len() as u64)
                .await
                .unwrap();
            assert_eq!(dec, payload);
        });
    }

    #[tokio::test]
    async fn loopback_receive_batch_end_to_end() {
        let dest = tempfile::tempdir().unwrap();
        let local = Ipv4Addr::LOCALHOST;
        let rx_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local, 0))).await.unwrap();
        let rx_port = rx_udp.local_addr().unwrap().port();
        let tx_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local, 0))).await.unwrap();
        tx_udp.connect(SocketAddr::V4(SocketAddrV4::new(local, rx_port))).await.unwrap();

        let dest_path = dest.path().to_path_buf();
        let rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = rx_udp.recv_from(&mut buf).await.unwrap();
            let SocketAddr::V4(peer_v4) = peer else { panic!("v4") };
            receive_lyra_session(
                rx_udp,
                peer_v4,
                &buf[..n],
                local,
                [1, 2, 3, 4],
                b"LinDrop",
                &dest_path,
                |offer| async move {
                    assert_eq!(offer.file_count, 2);
                    true
                },
            )
            .await
            .unwrap()
        });

        // Simulated Xiaomi phone sending 2 files via Receiver + Lane + TCP
        let mut sess = Session::new(Control::new(tx_udp));
        sess.negotiate(128, b"Mi15").await.unwrap();
        sess.open_service(APP_ID, &[0x11u8; 32]).await.unwrap();
        let ack = sess.logical(3, 4, &pb_message(&[(1, PbVal::Int(0))])).unwrap();
        sess.control.write(&ack).await.unwrap();

        let sess_key = sess.key.unwrap();
        let lane_key = [0x77u8; 32];
        let req_body = pb_message(&[
            (1, PbVal::Int(9)),
            (2, PbVal::Int(1)),
            (3, PbVal::Int(super::session::LOCAL)),
            (4, PbVal::Bytes(lane_key.to_vec())),
        ]);
        let mut frame = vec![0u8; 16 + req_body.len()];
        frame[0..4].copy_from_slice(&[0x10, 0x00, 0x02, 0x10]);
        let frame_len = frame.len() as u16;
        frame[4..6].copy_from_slice(&frame_len.to_be_bytes());
        frame[16..].copy_from_slice(&req_body);
        let sealed = aes256_gcm_encrypt(&sess_key, &frame).unwrap();
        let mut port_pkt = vec![0x29, 0x04];
        port_pkt.extend_from_slice(&((sealed.len() + 6) as u16).to_be_bytes());
        port_pkt.extend_from_slice(&[1, 1]);
        port_pkt.extend_from_slice(&sealed);
        sess.control.write(&port_pkt).await.unwrap();

        let port_rep = sess.control.read(Duration::from_secs(5)).await.unwrap();
        let dec_rep = aes256_gcm_decrypt(&sess_key, &port_rep[6..]).unwrap();
        let rep_map = super::control::pb_fields(&dec_rep[16..]).unwrap();
        let token = super::control::pb_u64(&rep_map, 2).unwrap() as u32;
        let lane_port = super::control::pb_u64(&rep_map, 3).unwrap() as u16;

        let lane_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local, 0))).await.unwrap();
        lane_udp.connect(SocketAddr::V4(SocketAddrV4::new(local, lane_port))).await.unwrap();
        let mut lane_ctrl = Control::new(lane_udp);
        lane_ctrl.write(&choice(0, &[number(0, token)])).await.unwrap();
        // Receive and discard the Express choice(4) token ACK (46 bytes) while sending KCP ACK back
        let mut ack_buf = vec![0u8; 1024];
        let mut received_ack = false;
        while !received_ack {
            let n = lane_ctrl.sock.recv(&mut ack_buf).await.unwrap();
            lane_ctrl.input(&ack_buf[..n]).await.unwrap();
            if ack_buf[4] == super::control::KCP_PUSH {
                let sz = u32::from_le_bytes(ack_buf[20..24].try_into().unwrap()) as usize;
                lane_ctrl.drain_buffer(sz);
                received_ack = true;
            }
        }

        async fn post_lane(ctrl: &mut Control, lane_key: &[u8; 32], payload: Vec<u8>) {
            let s = aes256_gcm_encrypt(lane_key, &choice(1, &[node(5, 0, &payload)])).unwrap();
            let mut p = vec![0x82, 0x58];
            p.extend_from_slice(&((s.len() + 8) as u16).to_be_bytes());
            p.extend_from_slice(&[0, 0, 0, 1]);
            p.extend_from_slice(&s);
            ctrl.write(&p).await.unwrap();
        }
        async fn recv_lane(ctrl: &mut Control, lane_key: &[u8; 32], exp: u16) -> super::express::ExpressRow {
            let p = ctrl.read(Duration::from_secs(5)).await.unwrap();
            let off = (p[1] & 15) as usize;
            let dec = aes256_gcm_decrypt(lane_key, &p[off..]).unwrap();
            let outer = parse_express(&dec, 1).unwrap();
            parse_express(val_bytes(&outer, 0, 5).unwrap(), exp).unwrap()
        }

        let hello = recv_lane(&mut lane_ctrl, &lane_key, 1).await;
        let tcp_port = val_u32(&hello, 3).unwrap() as u16;
        let tcp_key: [u8; 16] = val_bytes(&hello, 4, 5).unwrap().try_into().unwrap();

        let f1 = pb_message(&[(1, PbVal::Bytes(b"a.txt".to_vec())), (2, PbVal::Int(5)), (3, PbVal::Bytes(b"1".to_vec()))]);
        let f2 = pb_message(&[(1, PbVal::Bytes(b"b.txt".to_vec())), (2, PbVal::Int(6)), (3, PbVal::Bytes(b"2".to_vec()))]);
        let inv = pb_message(&[(1, PbVal::Int(1)), (3, PbVal::Bytes(b"99".to_vec())), (5, PbVal::Bytes(f1)), (5, PbVal::Bytes(f2))]);
        post_lane(&mut lane_ctrl, &lane_key, business(1, 1, &inv)).await;
        let _acc = recv_lane(&mut lane_ctrl, &lane_key, 2).await;

        let mut tcp = TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(local, tcp_port))).await.unwrap();
        for (sid, fid, name, data) in [(1u32, b"1", b"a.txt", b"hello".as_slice()), (2u32, b"2", b"b.txt", b"world!".as_slice())] {
            post_lane(&mut lane_ctrl, &lane_key, choice(3, &[number(0, 0), number(1, sid), offset(2, data.len() as u64), node(5, 4, name), node(5, 5, fid)])).await;
            let _m = recv_lane(&mut lane_ctrl, &lane_key, 4).await;
            tcp.write_all(&encode_block(&tcp_key, 0, data, sid).unwrap()).await.unwrap();
            tcp.write_all(&encode_block(&tcp_key, data.len() as u64, &[], sid).unwrap()).await.unwrap();
            tcp.flush().await.unwrap();
            let _d = recv_lane(&mut lane_ctrl, &lane_key, 5).await;
        }
        post_lane(&mut lane_ctrl, &lane_key, business(2, 7, &pb_message(&[(1, PbVal::Int(2)), (2, PbVal::Bytes(b"99".to_vec()))]))).await;
        let _end = recv_lane(&mut lane_ctrl, &lane_key, 2).await;

        let res = rx_task.await.unwrap();
        assert!(res.accepted);
        assert_eq!(res.files.len(), 2);
        assert_eq!(std::fs::read(dest.path().join("a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(dest.path().join("b.txt")).unwrap(), b"world!");
    }

    #[tokio::test]
    async fn loopback_send_single_and_batch() {
        use super::control::{pb_bytes, pb_fields, pb_u64};
        use super::send::send_lyra_files;
        use super::session::ReceiverSession;
        use tokio::net::TcpListener;

        let src_dir = tempfile::tempdir().unwrap();
        let f1 = src_dir.path().join("one.txt");
        let f2 = src_dir.path().join("two.txt");
        std::fs::write(&f1, b"alpha123").unwrap();
        std::fs::write(&f2, b"beta456789").unwrap();

        let local = Ipv4Addr::LOCALHOST;
        let srv_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(local, 0))).await.unwrap();
        let srv_port = srv_udp.local_addr().unwrap().port();

        let phone_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = srv_udp.recv_from(&mut buf).await.unwrap();
            srv_udp.connect(peer).await.unwrap();
            let mut ctrl = Control::new(srv_udp);
            ctrl.input(&buf[..n]).await.unwrap();
            let mut rx = ReceiverSession::new(ctrl);
            rx.accept_service([9, 8, 7, 6], b"MiPhone").await.unwrap();
            let key = rx.key.unwrap();
            let remote = rx.remote.unwrap() as u8;

            // Read proxy open (kind=5) and reply (kind=6) with channel=42
            let open_pkt = rx.control.read(Duration::from_secs(5)).await.unwrap();
            let dec = aes256_gcm_decrypt(&key, &open_pkt[5..]).unwrap();
            assert_eq!(dec[2], 5);

            async fn send_proxy(c: &mut Control, key: &[u8; 32], remote: u8, kind: u8, body: &[u8]) {
                let mut ch = vec![0u8; 16 + body.len()];
                ch[0..4].copy_from_slice(&[16, 0, kind, 16]);
                let ch_len = ch.len() as u16;
                ch[4..6].copy_from_slice(&ch_len.to_be_bytes());
                ch[16..].copy_from_slice(body);
                let s = aes256_gcm_encrypt(key, &ch).unwrap();
                let mut pkt = vec![33, 4];
                pkt.extend_from_slice(&((s.len() + 5) as u16).to_be_bytes());
                pkt.push(remote);
                pkt.extend_from_slice(&s);
                c.write(&pkt).await.unwrap();
            }
            async fn send_rtm(c: &mut Control, key: &[u8; 32], remote: u8, ev: &[u8]) {
                let mut b = Vec::with_capacity(12 + ev.len());
                b.extend_from_slice(&42u32.to_be_bytes());
                b.extend_from_slice(&[0x82, 0x38]);
                b.extend_from_slice(&((ev.len() + 8) as u16).to_be_bytes());
                b.extend_from_slice(&[0, 0, 0, 1]);
                b.extend_from_slice(ev);
                send_proxy(c, key, remote, 1, &b).await;
            }
            async fn recv_rtm(c: &mut Control, key: &[u8; 32], exp: u16) -> super::express::ExpressRow {
                let p = c.read(Duration::from_secs(5)).await.unwrap();
                let d = aes256_gcm_decrypt(key, &p[5..]).unwrap();
                parse_express(&d[28..], exp).unwrap()
            }

            let ch_rep = pb_message(&[(2, PbVal::Int(42)), (3, PbVal::Int(0))]);
            send_proxy(&mut rx.control, &key, remote, 6, &ch_rep).await;

            let tcp_l = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(local, 0))).await.unwrap();
            let tcp_p = tcp_l.local_addr().unwrap().port() as u32;
            let tcp_key = [0x55u8; 16];
            send_rtm(&mut rx.control, &key, remote, &choice(1, &[number(3, tcp_p), node(5, 4, &tcp_key), node(1, 5, &[1])])).await;

            let (mut tcp, _) = tcp_l.accept().await.unwrap();
            let inv_ev = recv_rtm(&mut rx.control, &key, 2).await;
            let inv_wrap = pb_fields(val_bytes(&inv_ev, 1, 5).unwrap()).unwrap();
            assert_eq!(pb_u64(&inv_wrap, 1), Some(1));
            let inv_inner = pb_bytes(&inv_wrap, 2).unwrap();
            let (scalars, _) = super::control::pb_fields_repeated(inv_inner, 5, 16).unwrap();
            let task = pb_bytes(&scalars, 3).unwrap().to_vec();

            let acc_body = pb_message(&[(1, PbVal::Int(1)), (2, PbVal::Bytes(task.clone())), (3, PbVal::Int(0))]);
            send_rtm(&mut rx.control, &key, remote, &business(1, 2, &acc_body)).await;

            let mut received = Vec::new();
            for (sid, expected_len) in [(1u32, 8u64), (2u32, 10u64)] {
                let f_ev = recv_rtm(&mut rx.control, &key, 3).await;
                assert_eq!(val_u32(&f_ev, 1).unwrap(), sid);
                send_rtm(&mut rx.control, &key, remote, &choice(4, &[number(0, sid), number(1, sid), number(2, 1)])).await;
                let b1 = read_block(&mut tcp, &tcp_key, sid, 0, expected_len).await.unwrap();
                let b2 = read_block(&mut tcp, &tcp_key, sid, b1.len() as u64, 0).await.unwrap();
                assert!(b2.is_empty());
                received.push(b1);
                send_rtm(&mut rx.control, &key, remote, &choice(5, &[number(0, sid), number(1, sid), number(2, 1)])).await;
            }
            let _fin = recv_rtm(&mut rx.control, &key, 2).await;
            let end_body = pb_message(&[(1, PbVal::Int(2)), (2, PbVal::Bytes(task)), (3, PbVal::Int(0))]);
            send_rtm(&mut rx.control, &key, remote, &business(2, 8, &end_body)).await;
            received
        });

        let res = send_lyra_files(local, srv_port, 128, local, "LinDrop-PC", &[f1, f2])
            .await
            .unwrap();
        assert_eq!(res.count, 2);
        assert_eq!(res.total_bytes, 18);
        let got = phone_task.await.unwrap();
        assert_eq!(got[0], b"alpha123");
        assert_eq!(got[1], b"beta456789");
    }
}
