use std::cell::RefCell;
use std::collections::VecDeque;

use hypha_protocol::ExitNodeState;

use super::*;
use crate::state::{DataPlaneState, ExitRouting};

const LOCAL: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const NEW_PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
const SUBNET: Prefix = (Ipv4Addr::new(198, 51, 100, 0), 24);
const LOWER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const UPPER: Ipv4Addr = Ipv4Addr::new(180, 0, 0, 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteKey {
    Linux,
    Darwin,
    Windows,
}

#[derive(Debug, PartialEq, Eq)]
enum Operation {
    Lookup(Ipv4Addr),
    Add(Prefix),
    Delete(Prefix),
}

#[derive(Debug)]
struct FakeRoutes {
    delete_key: DeleteKey,
    entries: BTreeMap<Prefix, Entry>,
    paths: BTreeMap<Ipv4Addr, Path>,
    operations: Vec<Operation>,
    failed_add: Option<Prefix>,
    failed_delete: VecDeque<Prefix>,
    failed_lookup: Option<Prefix>,
    race_add: Option<Prefix>,
    race_delete: Option<Prefix>,
}

impl FakeRoutes {
    fn new() -> Self {
        Self {
            delete_key: DeleteKey::Linux,
            entries: BTreeMap::new(),
            paths: BTreeMap::new(),
            operations: Vec::new(),
            failed_add: None,
            failed_delete: VecDeque::new(),
            failed_lookup: None,
            race_add: None,
            race_delete: None,
        }
    }

    fn seed(&mut self, prefix: Prefix, path: Path) {
        self.entries.insert(
            prefix,
            Entry {
                path: Some(path),
                marked: false,
                usable: true,
            },
        );
    }
}

fn interface(id: u8) -> String {
    format!("test{id}")
}

fn tun() -> Path {
    Path {
        interface: interface(1),
        gateway: None,
    }
}

fn physical() -> Path {
    Path {
        interface: interface(2),
        gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
    }
}

impl RouteBackend for FakeRoutes {
    fn delete_matches_owner(&self) -> bool {
        self.delete_key == DeleteKey::Linux
    }

    fn tun_path(&mut self) -> Result<Path> {
        Ok(tun())
    }

    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>> {
        ensure!(self.failed_lookup != Some(prefix), "route lookup failed");
        Ok(self.entries.get(&prefix).cloned().into_iter().collect())
    }

    fn best_route(&mut self, host: Ipv4Addr) -> Result<SelectedRoute> {
        self.operations.push(Operation::Lookup(host));
        if let Some((&(_, prefix_len), entry)) = self
            .entries
            .iter()
            .filter(|&(&(net, len), entry)| entry.usable && in_subnet(host, net, len))
            .max_by_key(|&(&(_, len), _)| len)
        {
            return Ok(SelectedRoute {
                path: entry.path.clone().unwrap(),
                prefix_len,
            });
        }
        let path = self.paths.get(&host).cloned().unwrap_or_else(physical);
        Ok(SelectedRoute {
            path,
            prefix_len: 0,
        })
    }

    fn add(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        self.operations.push(Operation::Add(prefix));
        if self.race_add == Some(prefix) {
            self.seed(prefix, path.clone());
        }
        ensure!(
            self.failed_add != Some(prefix) && !self.entries.contains_key(&prefix),
            "route create failed"
        );
        self.entries.insert(
            prefix,
            Entry {
                path: Some(path.clone()),
                marked: true,
                usable: true,
            },
        );
        Ok(())
    }

    fn delete_owned(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
        self.operations.push(Operation::Delete(prefix));
        if self.race_delete == Some(prefix) {
            self.seed(prefix, path.clone());
        }
        if self.failed_delete.front() == Some(&prefix) {
            self.failed_delete.pop_front();
            bail!("route delete failed");
        }
        ensure!(
            self.entries
                .get(&prefix)
                .is_some_and(|entry| match self.delete_key {
                    DeleteKey::Linux => entry.marked && entry.path.as_ref() == Some(path),
                    DeleteKey::Darwin => true,
                    DeleteKey::Windows => entry.path.as_ref() == Some(path),
                }),
            "route already replaced"
        );
        self.entries.remove(&prefix);
        Ok(())
    }
}

fn installer() -> Installer<FakeRoutes> {
    Installer::with_backend(FakeRoutes::new(), Ipv4Addr::new(100, 64, 1, 1)).unwrap()
}

fn reconcile_subnets(installer: &mut Installer<FakeRoutes>, subnets: Vec<Prefix>) {
    installer.reconcile(
        &DesiredOsRoutes::new(subnets, None, Vec::new()),
        || true,
        |_| {},
    );
}

fn exit(host: Ipv4Addr) -> FastRouteEntry {
    FastRouteEntry {
        dst_id: u32::from(host.octets()[3]),
        next_addr: (host, 7000).into(),
        direct: true,
    }
}

fn sync(installer: &mut Installer<FakeRoutes>, target: Option<Ipv4Addr>, required: &[Ipv4Addr]) {
    installer.sync_exit_node(target.map(exit), required, false, || true, &|_| {});
}

#[test]
fn existing_subnet_and_split_routes_are_never_claimed_or_deleted() {
    let mut installer = installer();
    installer.backend.seed(SUBNET, tun());
    installer.backend.seed(SPLIT_DEFAULTS[1], physical());
    reconcile_subnets(&mut installer, vec![SUBNET]);
    sync(&mut installer, Some(PEER), &[PEER]);
    installer.shutdown_cleanup().unwrap();

    assert!(installer.is_clean());
    assert!(!installer.exit_ready);
    assert_eq!(installer.backend.entries.len(), 2);
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Add(SUBNET)));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete(SUBNET)));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Add(SPLIT_DEFAULTS[1])));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete(SPLIT_DEFAULTS[1])));
}

#[test]
fn selected_physical_host_route_is_borrowed_and_never_deleted() {
    let mut installer = installer();
    let peer = (PEER, 32);
    installer.backend.seed(peer, physical());
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.exit_ready);
    assert!(installer.bypass.is_empty());
    sync(&mut installer, None, &[]);
    assert_eq!(installer.backend.entries.len(), 1);
    assert!(installer.backend.entries.contains_key(&peer));
    assert!(!installer.backend.operations.contains(&Operation::Add(peer)));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete(peer)));
}

#[test]
fn foreign_host_route_through_tun_blocks_takeover() {
    let mut installer = installer();
    installer.backend.seed((PEER, 32), tun());
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.is_clean());
    assert!(installer.backend.entries.contains_key(&(PEER, 32)));
    assert!(installer
        .backend
        .operations
        .iter()
        .all(|op| matches!(op, Operation::Lookup(_))));
}

#[test]
fn concurrent_create_or_replacement_is_preserved() {
    let mut installer = installer();
    installer.backend.race_add = Some(SUBNET);
    reconcile_subnets(&mut installer, vec![SUBNET]);
    assert!(installer.subnets.is_empty());
    reconcile_subnets(&mut installer, Vec::new());
    assert!(installer.backend.entries.contains_key(&SUBNET));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete(SUBNET)));

    installer.backend.entries.clear();
    installer.backend.race_add = None;
    reconcile_subnets(&mut installer, vec![SUBNET]);
    assert!(installer.subnets.contains_key(&SUBNET));
    installer.backend.race_delete = Some(SUBNET);
    reconcile_subnets(&mut installer, Vec::new());
    assert!(installer.subnets.is_empty());
    assert!(!installer.backend.entries[&SUBNET].marked);
}

#[test]
fn darwin_and_windows_key_only_deletes_are_never_used() {
    for key in [DeleteKey::Darwin, DeleteKey::Windows] {
        let mut backend = FakeRoutes::new();
        backend.delete_key = key;

        // A legacy route is replaced after the ownership query. A Windows replacement
        // retains the next-hop key, while Darwin can match even a different interface.
        backend.add(SUBNET, &tun()).unwrap();
        assert!(still_owned(&mut backend, SUBNET, &tun()).unwrap());
        let replacement = if key == DeleteKey::Darwin {
            physical()
        } else {
            tun()
        };
        backend.seed(SUBNET, replacement.clone());
        let Err(mut backend) = Installer::with_backend(backend, Ipv4Addr::new(100, 64, 1, 1))
        else {
            panic!("installer accepted key-only deletion");
        };
        assert_eq!(backend.operations.as_slice(), &[Operation::Add(SUBNET)]);
        assert_eq!(backend.entries[&SUBNET].path.as_ref(), Some(&replacement));
        assert!(!backend.entries[&SUBNET].marked);

        // Confirm the simulation models the unsafe API even if the old route matched
        // the owner in a preceding query. The policy above must prevent this call.
        backend.delete_owned(SUBNET, &tun()).unwrap();
        assert!(!backend.entries.contains_key(&SUBNET));
    }
}

#[test]
fn withdrawn_subnet_is_retried_after_failed_delete_or_lookup() {
    let mut installer = installer();
    reconcile_subnets(&mut installer, vec![SUBNET]);
    installer.backend.failed_lookup = Some(SUBNET);
    reconcile_subnets(&mut installer, Vec::new());
    assert!(installer.subnets.contains_key(&SUBNET));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete(SUBNET)));
    installer.backend.failed_lookup = None;
    installer.backend.failed_delete.push_back(SUBNET);
    reconcile_subnets(&mut installer, Vec::new());
    assert!(installer.subnets.contains_key(&SUBNET));
    reconcile_subnets(&mut installer, Vec::new());
    assert!(installer.is_clean());
    assert!(installer.backend.entries.is_empty());
}

#[test]
fn failed_required_bypass_rolls_back_partial_install_before_any_split() {
    let mut installer = installer();
    installer.backend.failed_add = Some((NEW_PEER, 32));
    installer.backend.failed_delete.push_back((PEER, 32));
    sync(&mut installer, Some(PEER), &[PEER, NEW_PEER]);
    assert!(installer.splits.is_empty());
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer.exit_ready);
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Add(SPLIT_DEFAULTS[0])));
    sync(&mut installer, None, &[]);
    assert!(installer.is_clean());
    assert!(installer.backend.entries.is_empty());
}

#[test]
fn partial_split_rollback_keeps_bypass_until_last_split_is_removed() {
    let mut installer = installer();
    installer.backend.failed_add = Some(SPLIT_DEFAULTS[1]);
    installer.backend.failed_delete.push_back(SPLIT_DEFAULTS[0]);
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(!installer.exit_ready);
    assert!(installer.splits.contains_key(&SPLIT_DEFAULTS[0]));
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete((PEER, 32))));
    sync(&mut installer, None, &[]);
    assert!(installer.is_clean());
    assert!(installer.backend.operations.ends_with(&[
        Operation::Delete(SPLIT_DEFAULTS[0]),
        Operation::Delete((PEER, 32)),
    ]));
}

#[test]
fn peer_change_waits_for_split_cleanup_before_discovering_new_physical_path() {
    let mut installer = installer();
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.exit_ready);
    installer.backend.operations.clear();
    installer.backend.failed_delete.push_back(SPLIT_DEFAULTS[1]);
    let new_path = Path {
        interface: interface(3),
        gateway: None,
    };
    installer.backend.paths.insert(NEW_PEER, new_path.clone());
    sync(&mut installer, Some(NEW_PEER), &[NEW_PEER]);
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer.exit_ready);
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Lookup(NEW_PEER)));

    installer.backend.operations.clear();
    sync(&mut installer, Some(NEW_PEER), &[NEW_PEER]);
    assert!(installer.exit_ready);
    assert_eq!(installer.bypass[&(NEW_PEER, 32)], new_path);
    assert!(!installer.bypass.contains_key(&(PEER, 32)));
    assert!(installer.backend.operations.windows(4).any(|ops| ops
        == [
            Operation::Delete(SPLIT_DEFAULTS[1]),
            Operation::Delete((PEER, 32)),
            Operation::Lookup(NEW_PEER),
            Operation::Add((NEW_PEER, 32)),
        ]));
}

#[test]
fn failed_bypass_for_a_new_peer_withdraws_both_splits_and_retries() {
    let mut installer = installer();
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.exit_ready);
    installer.backend.failed_add = Some((NEW_PEER, 32));
    sync(&mut installer, Some(PEER), &[PEER, NEW_PEER]);
    assert!(!installer.exit_ready);
    assert!(installer.is_clean());
    assert!(installer.backend.entries.is_empty());

    installer.backend.failed_add = None;
    sync(&mut installer, Some(PEER), &[PEER, NEW_PEER]);
    assert!(installer.exit_ready);
    assert_eq!(installer.bypass.len(), 2);
}

#[test]
fn externally_removed_owned_bypass_is_recreated_on_a_new_underlay() {
    let mut installer = installer();
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.exit_ready);
    installer.backend.entries.remove(&(PEER, 32));
    let replacement = Path {
        interface: interface(3),
        gateway: None,
    };
    installer.backend.paths.insert(PEER, replacement.clone());
    sync(&mut installer, Some(PEER), &[PEER]);
    assert!(installer.exit_ready);
    assert_eq!(installer.bypass[&(PEER, 32)], replacement);
}

#[test]
fn target_change_mid_install_rolls_back_the_first_split() {
    let mut installer = installer();
    let checks = std::cell::Cell::new(0);
    installer.sync_exit_node(
        Some(exit(PEER)),
        &[PEER],
        false,
        || {
            checks.set(checks.get() + 1);
            checks.get() == 1
        },
        &|_| {},
    );
    assert!(installer.is_clean());
    assert!(installer
        .backend
        .operations
        .contains(&Operation::Delete(SPLIT_DEFAULTS[0])));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Add(SPLIT_DEFAULTS[1])));
}

#[test]
fn shutdown_retries_with_bound_and_reports_remaining_routes() {
    let mut installer = installer();
    sync(&mut installer, Some(PEER), &[PEER]);
    installer.backend.failed_delete = VecDeque::from([SPLIT_DEFAULTS[0]; 3]);
    let error = installer.shutdown_cleanup().unwrap_err();
    assert!(error.to_string().contains("0.0.0.0/1"));
    assert!(error.to_string().contains("203.0.113.2/32"));
    assert_eq!(
        installer
            .backend
            .operations
            .iter()
            .filter(|op| **op == Operation::Delete(SPLIT_DEFAULTS[0]))
            .count(),
        3
    );
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    installer.shutdown_cleanup().unwrap();
    assert!(installer.is_clean());
}

fn reconcile_exit(
    installer: &mut Installer<FakeRoutes>,
    dp: &RefCell<DataPlaneState>,
    target: Option<Ipv4Addr>,
) {
    let desired = DesiredOsRoutes::new(Vec::new(), target.map(exit), target.into_iter().collect());
    installer.reconcile(
        &desired,
        || true,
        |state| {
            dp.borrow_mut().apply_system_exit(&desired, &desired, state);
        },
    );
}

#[test]
fn disabling_keeps_only_the_remaining_split_on_the_verified_exit() {
    let mut installer = installer();
    let dp = RefCell::new(DataPlaneState::new(1, LOCAL, [0; 32], 1380));
    dp.borrow_mut().set_exit_peers(&[exit(PEER)]);
    reconcile_exit(&mut installer, &dp, Some(PEER));
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, true).1.state,
        ExitNodeState::Active
    );

    installer.backend.failed_delete.push_back(SPLIT_DEFAULTS[0]);
    reconcile_exit(&mut installer, &dp, None);
    let (active, status) = dp.borrow().exit_status(ExitRouting::System, false);
    assert_eq!(active, Some(exit(PEER).dst_id));
    assert_eq!(status.state, ExitNodeState::Cleaning);
    assert_eq!(status.remaining_split_routes, ["0.0.0.0/1"]);
    assert!(status.error.is_some());
    assert_eq!(
        dp.borrow().lookup_route_for_ip(LOWER),
        Some((exit(PEER), true))
    );
    assert_eq!(dp.borrow().lookup_route_for_ip(UPPER), None);

    reconcile_exit(&mut installer, &dp, None);
    let (active, status) = dp.borrow().exit_status(ExitRouting::System, false);
    assert_eq!(active, None);
    assert_eq!(status.state, ExitNodeState::Off);
    assert!(status.remaining_split_routes.is_empty());
    assert!(installer.backend.entries.is_empty());
}

#[test]
fn switching_with_a_residual_split_drops_an_unusable_old_exit_and_retries() {
    let mut installer = installer();
    let dp = RefCell::new(DataPlaneState::new(1, LOCAL, [0; 32], 1380));
    dp.borrow_mut()
        .set_exit_peers(&[exit(PEER), exit(NEW_PEER)]);
    reconcile_exit(&mut installer, &dp, Some(PEER));

    installer
        .backend
        .failed_delete
        .extend([SPLIT_DEFAULTS[1]; 3]);
    reconcile_exit(&mut installer, &dp, Some(NEW_PEER));
    assert_eq!(dp.borrow().lookup_route_for_ip(LOWER), None);
    assert_eq!(
        dp.borrow().lookup_route_for_ip(UPPER),
        Some((exit(PEER), true))
    );
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, true).1.state,
        ExitNodeState::Cleaning
    );

    // The old peer can remain present in the mesh while losing its physical bypass.
    installer.backend.entries.remove(&(PEER, 32));
    reconcile_exit(&mut installer, &dp, Some(NEW_PEER));
    assert_eq!(dp.borrow().lookup_route_for_ip(UPPER), None);
    assert_eq!(dp.borrow().exit_status(ExitRouting::System, true).0, None);

    // A valid bypass alone also cannot keep an unadvertised or revoked exit live.
    installer.backend.seed((PEER, 32), physical());
    dp.borrow_mut().set_exit_peers(&[exit(NEW_PEER)]);
    dp.borrow_mut()
        .id_to_route
        .insert(exit(PEER).dst_id, exit(PEER));
    reconcile_exit(&mut installer, &dp, Some(NEW_PEER));
    assert_eq!(dp.borrow().lookup_route_for_ip(UPPER), None);

    reconcile_exit(&mut installer, &dp, Some(NEW_PEER));
    let (active, status) = dp.borrow().exit_status(ExitRouting::System, true);
    assert_eq!(active, Some(exit(NEW_PEER).dst_id));
    assert_eq!(status.state, ExitNodeState::Active);
    assert_eq!(
        dp.borrow().lookup_route_for_ip(LOWER),
        Some((exit(NEW_PEER), true))
    );
    assert_eq!(
        dp.borrow().lookup_route_for_ip(UPPER),
        Some((exit(NEW_PEER), true))
    );
}

#[test]
fn failed_bypass_is_reported_without_claiming_system_takeover() {
    let mut installer = installer();
    let dp = RefCell::new(DataPlaneState::new(1, LOCAL, [0; 32], 1380));
    dp.borrow_mut().set_exit_peers(&[exit(PEER)]);
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, true).1.state,
        ExitNodeState::Waiting
    );
    installer.backend.failed_add = Some((PEER, 32));
    reconcile_exit(&mut installer, &dp, Some(PEER));
    let (active, status) = dp.borrow().exit_status(ExitRouting::System, true);
    assert_eq!(active, None);
    assert_eq!(status.state, ExitNodeState::Failed);
    assert!(status.error.is_some());
    assert!(status.remaining_split_routes.is_empty());

    installer.backend.failed_add = None;
    reconcile_exit(&mut installer, &dp, Some(PEER));
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, true).1.state,
        ExitNodeState::Active
    );
}

#[test]
fn cancelled_takeover_never_reports_direct_while_a_split_can_still_land() {
    use std::cell::Cell;

    let mut worker = installer();
    let out = exit(PEER);
    let dp = RefCell::new(DataPlaneState::new(1, LOCAL, [0; 32], 1380));
    dp.borrow_mut().set_exit_peers(&[out]);
    let initial = DesiredOsRoutes::new(Vec::new(), Some(out), vec![PEER]);
    let off = DesiredOsRoutes::default();
    let cancelled = Cell::new(false);
    worker.backend.failed_delete.push_back(SPLIT_DEFAULTS[0]);
    worker.reconcile(
        &initial,
        || !cancelled.get(),
        |state| {
            if state.installing && state.splits != SplitDefaults::default() {
                cancelled.set(true);
            }
            let desired = if cancelled.get() { &off } else { &initial };
            dp.borrow_mut().apply_system_exit(desired, &initial, state);
            assert_ne!(
                dp.borrow()
                    .exit_status(ExitRouting::System, desired.exit.is_some())
                    .1
                    .state,
                ExitNodeState::Active
            );
        },
    );

    let (active, status) = dp.borrow().exit_status(ExitRouting::System, false);
    assert_eq!(status.state, ExitNodeState::Cleaning);
    assert_eq!(status.remaining_split_routes, ["0.0.0.0/1"]);
    assert_eq!(active, None);
    assert_eq!(dp.borrow().lookup_route_for_ip(LOWER), Some((out, true)));
    assert_eq!(dp.borrow().lookup_route_for_ip(UPPER), None);
    reconcile_exit(&mut worker, &dp, None);
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, false).1.state,
        ExitNodeState::Off
    );
}

#[test]
fn failed_first_takeover_drains_a_residual_split_until_the_endpoint_disappears() {
    let mut installer = installer();
    let dp = RefCell::new(DataPlaneState::new(1, LOCAL, [0; 32], 1380));
    let out = exit(PEER);
    dp.borrow_mut().set_exit_peers(&[out]);
    installer.backend.failed_add = Some(SPLIT_DEFAULTS[1]);
    installer
        .backend
        .failed_delete
        .extend([SPLIT_DEFAULTS[0]; 2]);
    reconcile_exit(&mut installer, &dp, Some(PEER));
    assert_eq!(dp.borrow().lookup_route_for_ip(LOWER), Some((out, true)));
    assert_eq!(dp.borrow().lookup_route_for_ip(UPPER), None);
    let (active, status) = dp.borrow().exit_status(ExitRouting::System, true);
    assert_eq!(active, None);
    assert_eq!(status.state, ExitNodeState::Cleaning);

    dp.borrow_mut().set_exit_peers(&[]);
    installer.backend.entries.remove(&(PEER, 32));
    reconcile_exit(&mut installer, &dp, None);
    assert_eq!(dp.borrow().lookup_route_for_ip(LOWER), None);
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, false).1.state,
        ExitNodeState::Cleaning
    );
    reconcile_exit(&mut installer, &dp, None);
    assert_eq!(
        dp.borrow().exit_status(ExitRouting::System, false).1.state,
        ExitNodeState::Off
    );
    assert!(installer.backend.entries.is_empty());
}

#[test]
fn manual_mode_withdraws_system_routes_and_preserves_tunnel_forwarding() {
    let mut installer = installer();
    let mut dataplane = DataPlaneState::new(1, "10.66.0.10".parse().unwrap(), [0; 32], 1380);
    let out = exit(PEER);
    dataplane.set_exit_peers(&[out]);
    let automatic = DesiredOsRoutes::new(vec![SUBNET], Some(out), vec![PEER]);
    installer.reconcile(&automatic, || true, |state| assert!(state.error.is_none()));
    assert_eq!(installer.observe_subnets(), [SUBNET]);
    let manual = DesiredOsRoutes::manual(Some(out));
    let dataplane = std::cell::RefCell::new(dataplane);
    installer.reconcile(
        &manual,
        || true,
        |state| {
            dataplane
                .borrow_mut()
                .apply_system_exit(&manual, &manual, state)
        },
    );
    assert!(installer.is_clean());
    let (active, status) = dataplane
        .borrow()
        .exit_status(ExitRouting::TunnelOnly, true);
    assert_eq!(active, Some(out.dst_id));
    assert_eq!(status.state, ExitNodeState::TunnelOnly);
}

#[test]
fn reconciling_one_disabled_subnet_keeps_the_other_routes() {
    let mut installer = installer();
    let other = ("192.0.2.0".parse().unwrap(), 24);
    reconcile_subnets(&mut installer, vec![SUBNET, other]);
    installer.backend.operations.clear();
    reconcile_subnets(&mut installer, vec![other]);
    assert_eq!(installer.observe_subnets(), [other]);
    assert_eq!(installer.backend.operations, [Operation::Delete(SUBNET)]);
    installer.backend.operations.clear();
    reconcile_subnets(&mut installer, vec![SUBNET, other]);
    assert_eq!(installer.observe_subnets().len(), 2);
    assert_eq!(installer.backend.operations, [Operation::Add(SUBNET)]);
}
