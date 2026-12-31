use std::{hint::black_box, sync::Barrier, time::Instant};

use hypha_crypto::{generate_x25519_keypair, EncryptIntoOutcome, SessionManager};

const PACKETS: usize = 200_000;
const PAYLOAD: usize = 1280;

fn transfer(tx: &SessionManager, rx: &SessionManager, src: u32, dst: u32, key: &[u8; 32]) {
    let payload = [0x5a; PAYLOAD];
    let mut wire = [0; PAYLOAD + 24];
    let mut plain = [0; PAYLOAD];
    for _ in 0..PACKETS {
        let (session, len) = match tx
            .encrypt_or_queue_into(dst, key, black_box(&payload), &mut wire)
            .unwrap()
        {
            EncryptIntoOutcome::Encrypted { session_id, len } => (session_id, len),
            _ => panic!("expected active session"),
        };
        assert_eq!(
            rx.decrypt_into(src, session, &wire[..len], &mut plain)
                .unwrap(),
            PAYLOAD
        );
        assert_eq!(black_box(&plain), &payload);
    }
}

#[test]
#[ignore = "run with --release --ignored --nocapture"]
fn noise_throughput() {
    let (a_secret, a_public) = generate_x25519_keypair();
    let (b_secret, b_public) = generate_x25519_keypair();
    let a = SessionManager::new(1, a_secret);
    let b = SessionManager::new(2, b_secret);
    let (session, init) = a.initiate_handshake(2, &b_public).unwrap();
    let (response, _) = b
        .handle_handshake_init(1, &a_public, session, &init)
        .unwrap();
    a.handle_handshake_resp(2, session, &response).unwrap();

    let start = Instant::now();
    transfer(&a, &b, 1, 2, &b_public);
    report("noise one-way", PACKETS, start);

    let barrier = Barrier::new(3);
    std::thread::scope(|threads| {
        let outbound = threads.spawn(|| {
            barrier.wait();
            transfer(&a, &b, 1, 2, &b_public);
        });
        let inbound = threads.spawn(|| {
            barrier.wait();
            transfer(&b, &a, 2, 1, &a_public);
        });
        let start = Instant::now();
        barrier.wait();
        outbound.join().unwrap();
        inbound.join().unwrap();
        report("noise full duplex", 2 * PACKETS, start);
    });
}

fn report(label: &str, packets: usize, start: Instant) {
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "{label}: {:.2} Gbit/s, {:.0} packets/s, {elapsed:.3}s",
        (packets * PAYLOAD * 8) as f64 / elapsed / 1e9,
        packets as f64 / elapsed
    );
}
