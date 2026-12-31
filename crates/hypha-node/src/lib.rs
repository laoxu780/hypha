pub const SOFTWARE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod acl;
pub mod api;
pub use hypha_config as config;
pub mod controlplane;
mod crl;
pub mod dataplane;
pub mod dns;
pub mod engine;
mod handle;
pub mod ipc;
mod ipc_dispatch;
mod matrix;
mod nat_status;
mod node_info;
pub mod onboarding;
pub mod os_route;
mod profile_dns;
mod profile_routes;
mod profiles;
mod route_delegate;
pub mod rpc;
mod runtime;
pub mod state;
pub mod tcp_mss;
pub mod tun_dev;
mod virtual_dns;
pub use route_delegate::{AndroidRouteSpec, RouteDelegate};

pub use acl::*;
pub use api::ApiServer;
pub use config::*;
pub use dns::*;
pub use engine::*;
pub use hypha_protocol::{
    MatrixCell, MatrixNode, MatrixSnapshot, MeshEdgeView, MeshNodeView, MeshRouteView,
    MeshSnapshot, MeshSubnetRouteView,
};
pub use ipc::*;
pub use onboarding::*;
pub use profiles::run_profiles;
pub use runtime::{run_node, RunArgs};
pub use tun_dev::*;

mod network_monitor;
