//! Standalone pure-Rust Wayland window & DRM lease display sink library (`kido-wl-sink`).

pub use kido_display_ipc as ipc;

pub mod client;
pub mod ergonomics;
pub mod ipc_tx;
pub mod protocols;
pub mod wire;

#[cfg(test)]
mod tests;
