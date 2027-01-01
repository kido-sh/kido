//! Clean-room Mac-free Apple UniversalMac `.ipsw` selective reader, `AEA1` /
//! `UDIF` extractor, and Kido `vma2` bundle builder.

pub mod aea1;
pub mod bundle;
pub mod inflate;
pub mod plist;
pub mod progress;
pub mod range_io;
pub mod udif;
pub mod zip64;
