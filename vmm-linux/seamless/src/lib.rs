//! Host Linux Wayland seamless window client for Kido Seamless Mode.
//!
//! Bridges guest window metadata, zero-copy `IOSurface` frames (blitted by
//! `kido-vk-worker` into `libgbm.so.1` linear `AR24` DMA-BUFs), local titlebar
//! drag and edge-resize hit-testing (`xdg_toplevel.move`/`resize`), overflowing
//! `xdg_popup` menus, and optional desktop wallpaper synchronization.

pub mod agent_conn;
pub mod demo;
pub mod gbm;
pub mod hit_test;
pub mod interaction;
pub mod json;
pub mod protocol;
pub mod scheduler;
pub mod vk_client;
pub mod vmm_input;
pub mod wallpaper;
pub mod wayland;

#[cfg(test)]
mod tests;
