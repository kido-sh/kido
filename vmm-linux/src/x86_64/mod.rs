pub mod acpi;
pub mod boot;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;
pub mod serial;
pub mod snapshot;
