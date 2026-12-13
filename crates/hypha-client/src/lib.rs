mod ipc;
mod join;

#[cfg(windows)]
pub use ipc::control_pipe_name;
pub use ipc::{send_control_request, wait_for_daemon};
pub use join::{join_network, perform_join};
