use std::sync::Arc;

use anyhow::Result;

use crate::{HyphaNodeHandle, TunDevice};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidRouteSpec {
    pub virtual_ip: String,
    pub prefix_len: u8,
    pub mtu: u16,
    pub dns_server: String,
    pub dns_search_domain: String,
    pub routes: Vec<String>,
    pub exit_active: bool,
}

/// Applies routes using the host application's VPN API and returns its replacement TUN.
pub trait RouteDelegate: Send + Sync {
    fn rebuild(&self, spec: AndroidRouteSpec) -> Result<Arc<dyn TunDevice>>;
}

impl HyphaNodeHandle {
    pub async fn route_spec(&self) -> AndroidRouteSpec {
        let ctrl = self.shared.control.read().await;
        let cert = ctrl.router.local_cert();
        let mut routes = if ctrl.config.manage_system_routes && ctrl.accept_routes && !ctrl.paused {
            ctrl.router
                .subnet_routes()
                .iter()
                .filter(|sub| ctrl.subnet_enabled(sub.network, sub.prefix))
                .filter(|sub| {
                    !hypha_nat::local_lan_overlaps_cidr(
                        sub.network,
                        sub.prefix,
                        Some(cert.virtual_ip),
                    )
                })
                .map(|sub| sub.cidr.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let exit_active = ctrl.config.manage_system_routes
            && !ctrl.paused
            && ctrl
                .exit_node
                .as_deref()
                .and_then(|target| ctrl.resolve_target(target))
                .is_some_and(|node| {
                    ctrl.router.is_exit_node(node) && ctrl.router.lookup_route(node).is_some()
                });
        if exit_active {
            routes.push("0.0.0.0/0".into());
        }
        routes.sort_unstable();
        routes.dedup();
        AndroidRouteSpec {
            virtual_ip: cert.virtual_ip.to_string(),
            prefix_len: cert.cidr_prefix,
            mtu: ctrl.config.mtu,
            dns_server: crate::virtual_dns::ADDRESS.to_string(),
            dns_search_domain: ctrl.config.dns_domain.clone(),
            routes,
            exit_active,
        }
    }

    pub async fn apply_route_delegate(
        &self,
        delegate: Arc<dyn RouteDelegate>,
        spec: AndroidRouteSpec,
    ) -> Result<()> {
        let applied = spec.clone();
        let tun = tokio::task::spawn_blocking(move || delegate.rebuild(spec)).await??;
        self.swap_tun(tun).await?;
        self.shared.update_data(|data| {
            data.delegated_exit = applied.exit_active;
            data.installed_subnets = applied
                .routes
                .iter()
                .filter_map(|route| {
                    let (ip, prefix, _) = hypha_router::parse_ipv4_cidr(route)?;
                    (prefix > 0).then_some((ip, prefix))
                })
                .collect();
        });
        Ok(())
    }
}
