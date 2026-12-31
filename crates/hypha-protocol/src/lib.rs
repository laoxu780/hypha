pub mod acl;
mod clock;
pub mod control;
pub mod error;
pub mod gossip;
pub mod identity;
pub mod packet;
pub mod version;

pub use acl::*;
pub use clock::*;
pub use control::*;
pub use error::*;
pub use gossip::*;
pub use identity::*;
pub use packet::*;

/// Recovers the guard of an advisory lock after a panic in another thread.
pub fn recover_lock<T>(result: std::sync::LockResult<T>) -> T {
    result.unwrap_or_else(std::sync::PoisonError::into_inner)
}

mod system_route;
pub use system_route::manual_route_command;
