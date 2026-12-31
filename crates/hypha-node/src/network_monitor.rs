use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use tokio::time::{Instant, MissedTickBehavior};

use crate::{state::SharedNode, HyphaNodeHandle};

const POLL: Duration = Duration::from_secs(2);
const DEBOUNCE: Duration = Duration::from_millis(500);
const DISCONTINUITY: Duration = Duration::from_secs(10);

pub(crate) async fn snapshot(shared: &SharedNode) -> std::io::Result<BTreeSet<IpAddr>> {
    let local_ip = shared.data.load().local_ip;
    hypha_nat::physical_addresses(|address| {
        address == local_ip
            || shared
                .profile_routes
                .as_ref()
                .is_some_and(|registry| registry.contains_virtual_ip(address))
    })
}

struct Detector {
    addresses: BTreeSet<IpAddr>,
    previous_tick: Instant,
    previous_wall: SystemTime,
    wake_pending: bool,
}

impl Detector {
    fn new(addresses: BTreeSet<IpAddr>, tick: Instant, wall: SystemTime) -> Self {
        Self {
            addresses,
            previous_tick: tick,
            previous_wall: wall,
            wake_pending: false,
        }
    }

    fn observe(&mut self, addresses: &BTreeSet<IpAddr>, tick: Instant, wall: SystemTime) -> bool {
        self.wake_pending |= tick.duration_since(self.previous_tick) > DISCONTINUITY
            || wall.duration_since(self.previous_wall).is_err()
            || wall
                .duration_since(self.previous_wall)
                .is_ok_and(|gap| gap > DISCONTINUITY);
        self.previous_tick = tick;
        self.previous_wall = wall;
        self.wake_pending || self.addresses != *addresses
    }

    fn recovered(&mut self, addresses: BTreeSet<IpAddr>) {
        self.addresses = addresses;
        self.wake_pending = false;
    }
}

pub(crate) async fn monitor(handle: HyphaNodeHandle) {
    let mut ticks = tokio::time::interval(POLL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut detector = None;
    loop {
        ticks.tick().await;
        let Ok(addresses) = snapshot(&handle.shared).await else {
            continue;
        };
        let now = Instant::now();
        let wall = SystemTime::now();
        let detector = detector.get_or_insert_with(|| Detector::new(addresses.clone(), now, wall));
        if !detector.observe(&addresses, now, wall) || handle.shared.data.load().paused {
            continue;
        }
        tokio::time::sleep(DEBOUNCE).await;
        let Ok(confirmed) = snapshot(&handle.shared).await else {
            continue;
        };
        if confirmed != addresses || handle.shared.data.load().paused {
            continue;
        }
        match handle.recover_network(None).await {
            Ok(()) => detector.recovered(confirmed),
            Err(error) => {
                tracing::warn!(%error, "could not recover after network change; retrying")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_address_change_and_suspend_even_without_monotonic_jump() {
        let tick = Instant::now();
        let wall = SystemTime::now();
        let old = ["192.0.2.1".parse().unwrap()].into_iter().collect();
        let new = ["192.0.2.2".parse().unwrap()].into_iter().collect();
        let mut detector = Detector::new(old, tick, wall);
        assert!(detector.observe(&new, tick + POLL, wall + POLL));
        detector.recovered(new.clone());
        assert!(!detector.observe(&new, tick + POLL * 2, wall + POLL * 2));
        assert!(detector.observe(&new, tick + POLL * 3, wall + Duration::from_secs(60)));
        assert!(detector.observe(&new, tick + POLL * 4, wall + Duration::from_secs(62)));
    }

    #[tokio::test]
    async fn recovery_rebinds_udp_and_withdraws_stale_direct_routes() {
        use crate::{HyphaNode, NodeOptions};
        use hypha_config::{NodeConfig, SignedPeerParams};
        use hypha_transport::{Transport, UdpTransport};
        use std::sync::Arc;

        let config = NodeConfig::init_network(
            "home".into(),
            "local".into(),
            "100.70.1.0/24".into(),
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            false,
            None,
        )
        .unwrap();
        let address = "127.0.0.1:51877".parse().unwrap();
        let peer = NodeConfig::create_signed_peer(SignedPeerParams {
            network_name: config.network_name.clone(),
            cidr: config.cidr.clone(),
            ca_secret: &config.ca_secret().unwrap().unwrap(),
            ca_pub: &config.ca_pub().unwrap(),
            node_name: "peer".into(),
            virtual_ip: "100.70.1.2".parse().unwrap(),
            listen_addr: address,
            public_endpoints: vec![address],
            is_relay: false,
            bootstrap_peers: vec![],
        })
        .unwrap()
        .cert()
        .unwrap();
        let id = peer.node_id;
        let transport = Arc::new(UdpTransport::bind(config.listen_addr).await.unwrap());
        let old_socket = transport.local_addr();
        let handle = HyphaNode::new(
            config,
            transport.clone(),
            None,
            NodeOptions::fast_for_tests(),
        )
        .unwrap()
        .spawn()
        .await
        .unwrap();
        {
            let mut ctrl = handle.shared.control.write().await;
            assert!(ctrl.router.upsert_peer_cert(
                peer,
                vec![address],
                hypha_config::now_unix_secs()
            ));
            ctrl.router.record_direct_link(id, address, 1, true);
        }
        handle.shared.sync_fast_routes().await;
        let snapshot = handle.shared.data.load_full();
        handle.shared.sync_fast_routes().await;
        assert!(std::sync::Arc::ptr_eq(
            &snapshot,
            &handle.shared.data.load_full()
        ));
        assert!(handle.shared.data.load().id_to_route.contains_key(&id));
        handle.notify_network_changed(Vec::new()).await.unwrap();
        assert_ne!(transport.local_addr(), old_socket);
        assert!(handle
            .shared
            .control
            .read()
            .await
            .router
            .direct_link(id)
            .is_none());
        assert!(!handle.shared.data.load().id_to_route.contains_key(&id));
        handle.shutdown();
        handle.wait_stopped().await.unwrap();
    }
}
