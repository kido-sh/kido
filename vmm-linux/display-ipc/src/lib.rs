//! Shared zero-desktop-dependency wire protocol (`KDSP` v1) and `AF_UNIX` `SOCK_SEQPACKET` +
//! `SCM_RIGHTS` transport for `kido-vmm` and out-of-process display sinks (`kido-wl-sink`).

pub mod proto;
pub mod transport;

pub use proto::*;
pub use transport::*;
