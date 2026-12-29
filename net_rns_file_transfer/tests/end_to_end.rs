//! End-to-end two-node pure-Rust Reticulum file transfer tests over both
//! `MemoryInterface` and loopback `TcpServerInterface` <-> `TcpClientInterface`.

use net_file_transfer::chunked_transfer;
use net_file_transfer::node::TransferConfig;
use net_file_transfer::protocol::cmd;
use net_file_transfer::rns::interface::{
    MemoryInterface, PacketInterface, TcpClientInterface, TcpServerInterface,
};
use net_file_transfer::{Event, Receiver, Sender, SenderIdentity, Session};
use serde_json::json;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn make_config(
    dir: &Path,
    iface: Arc<dyn PacketInterface>,
    chunk_size: u64,
    max_resource_size: u64,
    identify_sender: bool,
) -> TransferConfig {
    TransferConfig {
        receive_dir: dir.join("received"),
        identity_path: dir.join("identity"),
        rns_config_dir: dir.join("reticulum"),
        chunk_size,
        max_resource_size,
        max_concurrent_links: 16,
        identify_sender,
        partial_max_age_secs: 0,
        accept_timeout: Duration::from_secs(5),
        interface: Some(iface),
    }
}

fn wait_for_announce(session: &mut Session, expected_dest: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Event::AnnounceReceived { dest_hash, .. }) = session
            .bridge_mut()
            .events
            .recv_timeout(Duration::from_millis(100))
            && dest_hash == expected_dest
        {
            return true;
        }
    }
    false
}

#[test]
fn memory_interface_multi_chunk_verified_sender_transfer() {
    let (iface_a, iface_b) = MemoryInterface::pair();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    let payload: Vec<u8> = (0..12_345).map(|i| ((i * 37) % 256) as u8).collect();
    let src_file = dir_a.path().join("hello.bin");
    std::fs::write(&src_file, &payload).unwrap();
    let expected_hash = chunked_transfer::file_id_for(&src_file).unwrap();

    let cfg_a = make_config(dir_a.path(), iface_a, 4096, 1024 * 1024, true);
    let cfg_b = make_config(dir_b.path(), iface_b, 4096, 1024 * 1024, false);

    let mut session_a = Session::start(cfg_a).unwrap();
    let mut session_b = Session::start(cfg_b).unwrap();
    let sender_id_hash = session_a.identity_hash.clone();
    let dest_b = session_b.destination_hash.clone();

    let observed_sender: Arc<Mutex<Option<SenderIdentity>>> = Arc::new(Mutex::new(None));
    let observed_clone = observed_sender.clone();
    let receiver = Receiver::with_offer_policy(Box::new(move |offer| {
        if let Ok(mut g) = observed_clone.lock() {
            *g = Some(offer.sender.clone());
        }
        true
    }));
    session_b.attach_receiver(receiver).unwrap();

    // B announces; A receives and opens a link.
    session_b
        .bridge_mut()
        .call(cmd::ANNOUNCE, json!({}), Duration::from_secs(2))
        .unwrap();
    assert!(
        wait_for_announce(&mut session_a, &dest_b, Duration::from_secs(120)),
        "timed out waiting for announce from {dest_b}"
    );

    let running_b = Arc::new(AtomicBool::new(true));
    let running_b_flag = running_b.clone();
    let recv_thread = thread::spawn(move || {
        session_b.run(false, running_b_flag).unwrap();
    });

    let mut sender = Sender::new();
    sender
        .send(session_a.bridge_mut(), &dest_b, &src_file)
        .unwrap();
    session_a.attach_sender(sender).unwrap();
    let running_a = Arc::new(AtomicBool::new(true));
    session_a.run(true, running_a).unwrap();
    assert!(session_a.sender_succeeded(), "transfer should succeed");

    running_b.store(false, Ordering::SeqCst);
    recv_thread.join().unwrap();

    let saved = dir_b.path().join("received").join("hello.bin");
    assert!(saved.is_file(), "received file must exist");
    assert_eq!(
        chunked_transfer::file_id_for(&saved).unwrap(),
        expected_hash
    );
    assert_eq!(std::fs::read(&saved).unwrap(), payload);
    assert_eq!(
        observed_sender.lock().unwrap().clone(),
        Some(SenderIdentity::Verified(sender_id_hash))
    );
}

/// Sends files of which the receiver has chunks of another size than the
/// sender's 2048 bytes.
fn resend_with_another_chunk_size(
    session: &mut Session,
    link_id: &str,
    source_dir: &Path,
    received: &Path,
) {
    // 2400 also splits the file into 3 chunks, so the difference only shows once
    // a new chunk arrives.
    for (name, staged_size, attempts) in [("larger.bin", 4096, 1), ("similar.bin", 2400, 2)] {
        let file = source_dir.join(name);
        let data: Vec<u8> = (0..5000).map(|i| ((i + staged_size) % 241) as u8).collect();
        std::fs::write(&file, &data).unwrap();
        let file_id = chunked_transfer::file_id_for(&file).unwrap();
        for i in 0..5000 / staged_size {
            let chunk = chunked_transfer::chunk_bytes(&file, i, staged_size).unwrap();
            chunked_transfer::write_chunk(received, &file_id, i, &chunk).unwrap();
        }
        for attempt in 1..=attempts {
            session.start_next_file(link_id, &file).unwrap();
            session.run(true, Arc::new(AtomicBool::new(true))).unwrap();
            assert_eq!(session.sender_succeeded(), attempt == attempts, "{name}");
        }
        assert_eq!(std::fs::read(received.join(name)).unwrap(), data);
    }
}

#[test]
fn tcp_loopback_transfer_zero_byte_and_resume_and_reject_and_oversized() {
    let server = TcpServerInterface::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr();
    let server_thread = thread::spawn(move || server.accept().unwrap());
    let client_iface: Arc<dyn PacketInterface> =
        Arc::new(TcpClientInterface::connect(addr).unwrap());
    let server_iface: Arc<dyn PacketInterface> = Arc::new(server_thread.join().unwrap());

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    let cfg_a = make_config(dir_a.path(), client_iface, 2048, 64 * 1024, false);
    let cfg_b = make_config(dir_b.path(), server_iface, 2048, 16 * 1024, false);

    let mut session_a = Session::start(cfg_a).unwrap();
    let mut session_b = Session::start(cfg_b).unwrap();
    let dest_b = session_b.destination_hash.clone();

    session_b
        .bridge_mut()
        .call(cmd::ANNOUNCE, json!({}), Duration::from_secs(2))
        .unwrap();
    assert!(
        wait_for_announce(&mut session_a, &dest_b, Duration::from_secs(120)),
        "timed out waiting for announce from {dest_b}"
    );

    let allow_name = Arc::new(Mutex::new("allow".to_string()));
    let allow_clone = allow_name.clone();
    session_b
        .attach_receiver(Receiver::new(Box::new(move |name, _size| {
            let mode = allow_clone.lock().unwrap().clone();
            mode == "allow" || !name.contains("reject")
        })))
        .unwrap();

    let running_b = Arc::new(AtomicBool::new(true));
    let running_b_flag = running_b.clone();
    let recv_thread = thread::spawn(move || {
        session_b.run(false, running_b_flag).unwrap();
    });

    // 1. 0-byte file transfer
    let empty_file = dir_a.path().join("empty.bin");
    std::fs::write(&empty_file, b"").unwrap();
    let mut sender = Sender::new();
    let link_id = sender.open_link(session_a.bridge_mut(), &dest_b).unwrap();
    sender
        .start_send(session_a.bridge_mut(), &link_id, &empty_file)
        .unwrap();
    session_a.attach_sender(sender).unwrap();
    session_a
        .run(true, Arc::new(AtomicBool::new(true)))
        .unwrap();
    assert!(session_a.sender_succeeded(), "0-byte transfer must succeed");
    assert_eq!(
        std::fs::read(dir_b.path().join("received").join("empty.bin")).unwrap(),
        b""
    );

    // 2. Resumed transfer (pre-stage chunk 0 on receiver)
    let resume_data: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
    let resume_file = dir_a.path().join("resume.bin");
    std::fs::write(&resume_file, &resume_data).unwrap();
    let resume_fid = chunked_transfer::file_id_for(&resume_file).unwrap();
    chunked_transfer::write_chunk(
        &dir_b.path().join("received"),
        &resume_fid,
        0,
        resume_data.get(..2048).unwrap(),
    )
    .unwrap();
    session_a.start_next_file(&link_id, &resume_file).unwrap();
    session_a
        .run(true, Arc::new(AtomicBool::new(true)))
        .unwrap();
    assert!(
        session_a.sender_succeeded(),
        "resumed transfer must succeed"
    );
    assert_eq!(
        std::fs::read(dir_b.path().join("received").join("resume.bin")).unwrap(),
        resume_data
    );

    // 3. Chunks staged with another chunk size
    let received = dir_b.path().join("received");
    resend_with_another_chunk_size(&mut session_a, &link_id, dir_a.path(), &received);

    // 4. Rejected transfer
    *allow_name.lock().unwrap() = "reject".to_string();
    let reject_file = dir_a.path().join("reject_me.bin");
    std::fs::write(&reject_file, b"nope").unwrap();
    session_a.start_next_file(&link_id, &reject_file).unwrap();
    session_a
        .run(true, Arc::new(AtomicBool::new(true)))
        .unwrap();
    assert!(!session_a.sender_succeeded(), "rejected transfer must fail");
    assert!(!dir_b.path().join("received").join("reject_me.bin").exists());

    // 5. Oversized file rejection (receiver max_resource_size is 16 KiB)
    let big_file = dir_a.path().join("too_big.bin");
    std::fs::write(&big_file, vec![0xABu8; 20 * 1024]).unwrap();
    session_a.start_next_file(&link_id, &big_file).unwrap();
    session_a
        .run(true, Arc::new(AtomicBool::new(true)))
        .unwrap();
    assert!(
        !session_a.sender_succeeded(),
        "oversized transfer must fail"
    );
    assert!(!dir_b.path().join("received").join("too_big.bin").exists());

    running_b.store(false, Ordering::SeqCst);
    recv_thread.join().unwrap();
}
