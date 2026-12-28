// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

pub mod coap;
pub mod crypto;
pub mod receive;
pub mod send;

#[cfg(test)]
mod tests {
    use super::crypto::Identity;
    use super::receive::receive_session_inner;
    use super::send::send_files;
    use rsa::RsaPrivateKey;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn end_to_end_huawei_loopback_batch() {
        let mut rng = rand::rngs::OsRng;
        let rx_id = Identity::from_private_key(RsaPrivateKey::new(&mut rng, 2048).unwrap()).unwrap();
        let tx_id = Identity::from_private_key(RsaPrivateKey::new(&mut rng, 2048).unwrap()).unwrap();

        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();

        let f1 = src_dir.path().join("中文测试.txt");
        let f2 = src_dir.path().join("empty.txt");
        let f3 = src_dir.path().join("chunked.bin");
        let big_data: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f1, b"hello huawei share rust!").unwrap();
        std::fs::write(&f2, b"").unwrap();
        std::fs::write(&f3, &big_data).unwrap();

        let lo = Ipv4Addr::LOCALHOST;
        let listener = TcpListener::bind(SocketAddrV4::new(lo, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dst_path = dst_dir.path().to_path_buf();

        let rx_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            receive_session_inner(stream, lo, lo, &rx_id, "Rust-RX", &dst_path, true, |offer| async move {
                assert_eq!(offer.file_count, 3);
                assert!(offer.peer_fingerprint.starts_with("huawei-key:"));
                true
            })
            .await
            .unwrap()
        });

        let send_res = send_files(lo, port, lo, &tx_id, "Rust-TX", &[f1, f2, f3])
            .await
            .unwrap();
        let recv_res = rx_task.await.unwrap();

        assert!(recv_res.accepted);
        assert_eq!(send_res.count, 3);
        assert_eq!(recv_res.files.len(), 3);
        assert_eq!(std::fs::read(dst_dir.path().join("中文测试.txt")).unwrap(), b"hello huawei share rust!");
        assert_eq!(std::fs::read(dst_dir.path().join("empty.txt")).unwrap(), b"");
        assert_eq!(std::fs::read(dst_dir.path().join("chunked.bin")).unwrap(), big_data);
        assert_eq!(recv_res.files.iter().map(|f| f.bytes).sum::<u64>(), send_res.total_bytes);
    }
}
