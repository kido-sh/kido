pub mod acpi;
pub mod boot;
pub mod cpuid;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;
pub mod serial;
pub mod snapshot;
