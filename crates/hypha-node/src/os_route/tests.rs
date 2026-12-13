use std::collections::VecDeque;

use super::*;

const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
const NEW_PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
const SUBNET: Prefix = (Ipv4Addr::new(198, 51, 100, 0), 24);

#[derive(Debug, PartialEq, Eq)]
enum Operation {
    Lookup(Ipv4Addr),
    Add(Prefix),
    Delete(Prefix),
}

struct FakeRoutes {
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
                cached: false,
            },
        );
    }
}

fn interface(id: u8) -> platform::Interface {
    #[cfg(target_os = "windows")]
    return u64::from(id);
    #[cfg(not(target_os = "windows"))]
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
    fn tun_path(&mut self) -> Result<Path> {
        Ok(tun())
    }

    fn exact(&mut self, prefix: Prefix) -> Result<Vec<Entry>> {
        ensure!(self.failed_lookup != Some(prefix), "route lookup failed");
        Ok(self
            .entries
            .get(&prefix)
            .into_iter()
            .map(|entry| Entry {
                path: entry.path.clone(),
                marked: entry.marked,
                usable: entry.usable,
                cached: entry.cached,
            })
            .collect())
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
                cached: false,
            },
        );
        Ok(())
    }

    fn delete(&mut self, prefix: Prefix, path: &Path) -> Result<()> {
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
                .is_some_and(|entry| entry.marked && entry.path.as_ref() == Some(path)),
            "route already replaced"
        );
        self.entries.remove(&prefix);
        Ok(())
    }
}

fn installer() -> OsRouteInstaller<FakeRoutes> {
    OsRouteInstaller::with_backend(FakeRoutes::new(), Ipv4Addr::new(100, 64, 1, 1))
}

fn reconcile_subnets(installer: &mut OsRouteInstaller<FakeRoutes>, subnets: Vec<Prefix>) {
    installer.reconcile_when_current(&DesiredOsRoutes::new(subnets, None, Vec::new()), || true);
}

#[test]
fn existing_subnet_and_split_routes_are_never_claimed_or_deleted() {
    let mut installer = installer();
    installer.backend.seed(SUBNET, tun());
    installer.backend.seed(SPLIT_DEFAULTS[1], physical());
    reconcile_subnets(&mut installer, vec![SUBNET]);
    installer.sync_exit_node(true, &[PEER], || true);
    installer.shutdown_cleanup().unwrap();

    assert!(installer.is_clean());
    assert!(!installer.exit_active);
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
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(installer.exit_active);
    assert!(installer.bypass.is_empty());
    installer.sync_exit_node(false, &[], || true);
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
    installer.sync_exit_node(true, &[PEER], || true);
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
    installer.sync_exit_node(true, &[PEER, NEW_PEER], || true);
    assert!(installer.splits.is_empty());
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer.exit_active);
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Add(SPLIT_DEFAULTS[0])));
    installer.sync_exit_node(false, &[], || true);
    assert!(installer.is_clean());
    assert!(installer.backend.entries.is_empty());
}

#[test]
fn partial_split_rollback_keeps_bypass_until_last_split_is_removed() {
    let mut installer = installer();
    installer.backend.failed_add = Some(SPLIT_DEFAULTS[1]);
    installer.backend.failed_delete.push_back(SPLIT_DEFAULTS[0]);
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(!installer.exit_active);
    assert!(installer.splits.contains_key(&SPLIT_DEFAULTS[0]));
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Delete((PEER, 32))));
    installer.sync_exit_node(false, &[], || true);
    assert!(installer.is_clean());
    assert!(installer.backend.operations.ends_with(&[
        Operation::Delete(SPLIT_DEFAULTS[0]),
        Operation::Delete((PEER, 32)),
    ]));
}

#[test]
fn peer_change_waits_for_split_cleanup_before_discovering_new_physical_path() {
    let mut installer = installer();
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(installer.exit_active);
    installer.backend.operations.clear();
    installer.backend.failed_delete.push_back(SPLIT_DEFAULTS[1]);
    let new_path = Path {
        interface: interface(3),
        gateway: None,
    };
    installer.backend.paths.insert(NEW_PEER, new_path.clone());
    installer.sync_exit_node(true, &[NEW_PEER], || true);
    assert!(installer.bypass.contains_key(&(PEER, 32)));
    assert!(!installer.exit_active);
    assert!(!installer
        .backend
        .operations
        .contains(&Operation::Lookup(NEW_PEER)));

    installer.backend.operations.clear();
    installer.sync_exit_node(true, &[NEW_PEER], || true);
    assert!(installer.exit_active);
    assert_eq!(installer.bypass[&(NEW_PEER, 32)], new_path);
    assert!(!installer.bypass.contains_key(&(PEER, 32)));
    assert!(installer.backend.operations.starts_with(&[
        Operation::Delete(SPLIT_DEFAULTS[1]),
        Operation::Lookup(NEW_PEER),
        Operation::Add((NEW_PEER, 32)),
    ]));
    assert_eq!(
        installer.backend.operations.last(),
        Some(&Operation::Delete((PEER, 32)))
    );
}

#[test]
fn failed_bypass_for_a_new_peer_withdraws_both_splits_and_retries() {
    let mut installer = installer();
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(installer.exit_active);
    installer.backend.failed_add = Some((NEW_PEER, 32));
    installer.sync_exit_node(true, &[PEER, NEW_PEER], || true);
    assert!(!installer.exit_active);
    assert!(installer.is_clean());
    assert!(installer.backend.entries.is_empty());

    installer.backend.failed_add = None;
    installer.sync_exit_node(true, &[PEER, NEW_PEER], || true);
    assert!(installer.exit_active);
    assert_eq!(installer.bypass.len(), 2);
}

#[test]
fn externally_removed_owned_bypass_is_recreated_on_a_new_underlay() {
    let mut installer = installer();
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(installer.exit_active);
    installer.backend.entries.remove(&(PEER, 32));
    let replacement = Path {
        interface: interface(3),
        gateway: None,
    };
    installer.backend.paths.insert(PEER, replacement.clone());
    installer.sync_exit_node(true, &[PEER], || true);
    assert!(installer.exit_active);
    assert_eq!(installer.bypass[&(PEER, 32)], replacement);
}

#[test]
fn target_change_mid_install_rolls_back_the_first_split() {
    let mut installer = installer();
    let checks = std::cell::Cell::new(0);
    installer.sync_exit_node(true, &[PEER], || {
        checks.set(checks.get() + 1);
        checks.get() == 1
    });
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
    installer.sync_exit_node(true, &[PEER], || true);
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
