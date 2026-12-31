//! Per-chip / per-device snapshot codec policy driven by runtime hardware probes.
//!
//! Centralizes all decisions on raw-sparse vs chunked-LZ4 mode, SIMD zero-page
//! scanning, chunk granularity, and parallel worker counts so local instant
//! `MAP_PRIVATE` CoW fork stays zero-copy while archive/transfer/migration paths
//! saturate available memory bandwidth without starving host IRQs or vCPUs.

#[cfg(target_os = "linux")]
use crate::cpu_topology::probe_host_cpu_topology;
use crate::cpu_topology::HostCpuTopology;
use crate::snapshot_codec::zero_scan::{active_scanner, SimdScannerKind};

/// Default chunk size for chunked sparse-LZ4 archives (`2 MiB`).
pub const DEFAULT_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Minimum allowed chunk size (`64 KiB`).
pub const MIN_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum allowed chunk size (`16 MiB`).
pub const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on parallel codec workers to prevent memory-bandwidth thrashing.
pub const MAX_CODEC_WORKERS: usize = 8;
/// Small-SBC thread ceiling (e.g., 4-core ARM64 SBC) preserving 1 core for IRQs/I/O.
pub const SMALL_SBC_MAX_WORKERS: usize = 3;
/// Minimum RAM size where chunked LZ4 beats raw framing overhead for archive/network.
pub const MIN_LZ4_ARCHIVE_RAM_BYTES: u64 = 256 * 1024;

/// Destination / transfer class driving snapshot codec selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferTarget {
    /// Local NVMe/APFS/ext4/XFS instant `MAP_PRIVATE` CoW fork (`ram.bin` sparse raw).
    LocalFork,
    /// Snapshot cold archiving, SD/eMMC persistence, or portable snapshot export (`ram.klsn`).
    ArchiveStorage,
    /// Cross-host live migration or remote object-storage upload/download.
    NetworkMigration,
}

impl TransferTarget {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local-fork" | "local" | "fork" => Ok(Self::LocalFork),
            "archive" | "storage" | "archive-storage" => Ok(Self::ArchiveStorage),
            "network" | "migration" | "network-migration" => Ok(Self::NetworkMigration),
            other => Err(format!(
                "invalid transfer target '{other}' (expected local-fork, archive, or network)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalFork => "local-fork",
            Self::ArchiveStorage => "archive",
            Self::NetworkMigration => "network",
        }
    }
}

/// Broad hardware class used to cap worker thread budgets cleanly per chip family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipClass {
    /// 1-to-4 core SBCs (e.g., quad-core ARM64 boards with shared LPDDR4X).
    SmallSbc,
    /// Heterogeneous multi-tier CPUs (big.LITTLE ARM64, Apple Silicon, or hybrid x86_64).
    Heterogeneous,
    /// Homogeneous multi-core desktop/server CPUs (8+ uniform cores).
    HighCoreDesktopOrServer,
}

impl ChipClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmallSbc => "small-sbc",
            Self::Heterogeneous => "heterogeneous",
            Self::HighCoreDesktopOrServer => "high-core-host",
        }
    }
}

/// Selected snapshot RAM encoding mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCodecMode {
    /// Uncompressed sparse `ram.bin` preserving zero-copy `MAP_PRIVATE` CoW fork.
    RawSparse,
    /// Parallel chunked sparse-LZ4 archive (`KLSN0001`).
    Lz4Chunked,
}

impl SnapshotCodecMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "raw" | "none" | "sparse" => Ok(Self::RawSparse),
            "lz4" | "lz4-chunked" | "chunked" => Ok(Self::Lz4Chunked),
            other => Err(format!(
                "invalid snapshot codec mode '{other}' (expected raw or lz4)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawSparse => "raw-sparse",
            Self::Lz4Chunked => "lz4-chunked",
        }
    }
}

/// Probed host hardware characteristics relevant to snapshot codec tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProfile {
    pub total_cpus: usize,
    pub perf_cpus: usize,
    pub eff_cpus: usize,
    pub is_heterogeneous: bool,
    pub cpu0_is_perf: bool,
    pub simd_scanner: SimdScannerKind,
    pub hw_crc32c: bool,
    pub page_size: usize,
}

impl HardwareProfile {
    /// Probes the local host CPU topology, SIMD width, hardware CRC32C support, and page size.
    pub fn probe() -> Self {
        let simd_scanner = active_scanner();
        let hw_crc32c = probe_hw_crc32c();
        let page_size = probe_host_page_size();

        #[cfg(target_os = "linux")]
        {
            let topo = probe_host_cpu_topology();
            if !topo.active_cpus().is_empty() {
                return Self::from_topology(&topo, simd_scanner, hw_crc32c, page_size);
            }
        }

        #[cfg(target_os = "macos")]
        {
            if let Some(p) = probe_macos_cpu_profile(simd_scanner, hw_crc32c, page_size) {
                return p;
            }
        }

        let total = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        Self {
            total_cpus: total,
            perf_cpus: total,
            eff_cpus: 0,
            is_heterogeneous: false,
            cpu0_is_perf: true,
            simd_scanner,
            hw_crc32c,
            page_size,
        }
    }

    /// Builds a `HardwareProfile` from an explicit `HostCpuTopology` (deterministic for tests).
    pub fn from_topology(
        topo: &HostCpuTopology,
        simd_scanner: SimdScannerKind,
        hw_crc32c: bool,
        page_size: usize,
    ) -> Self {
        let active = topo.active_cpus();
        let perf = topo.performance_cpus_ranked();
        let eff = topo.efficiency_cpus_ranked();
        let total_cpus = active.len().max(1);
        let perf_cpus = if perf.is_empty() { total_cpus } else { perf.len() };
        let eff_cpus = eff.len();
        let is_heterogeneous = topo.is_heterogeneous();
        let cpu0_is_perf = perf.contains(&0);
        Self {
            total_cpus,
            perf_cpus,
            eff_cpus,
            is_heterogeneous,
            cpu0_is_perf,
            simd_scanner,
            hw_crc32c,
            page_size: normalize_page_size(page_size),
        }
    }

    /// Classifies the host chip family for thread-budget sizing.
    pub fn chip_class(&self) -> ChipClass {
        if self.total_cpus <= 4 {
            ChipClass::SmallSbc
        } else if self.is_heterogeneous && self.eff_cpus > 0 {
            ChipClass::Heterogeneous
        } else {
            ChipClass::HighCoreDesktopOrServer
        }
    }
}

/// Centralized, profiling-backed snapshot codec execution policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCodecPolicy {
    pub mode: SnapshotCodecMode,
    pub target: TransferTarget,
    pub chip_class: ChipClass,
    pub zero_scan: SimdScannerKind,
    pub hw_crc32c: bool,
    pub chunk_bytes: usize,
    pub worker_threads: usize,
    pub incompressible_bailout: bool,
}

impl SnapshotCodecPolicy {
    /// Resolves the recommended policy for `(hw, target, ram_bytes)`.
    pub fn resolve(hw: &HardwareProfile, target: TransferTarget, ram_bytes: u64) -> Self {
        let chip_class = hw.chip_class();
        let mode = match target {
            // Never interpose LZ4 on local instant MAP_PRIVATE CoW forks.
            TransferTarget::LocalFork => SnapshotCodecMode::RawSparse,
            TransferTarget::ArchiveStorage | TransferTarget::NetworkMigration => {
                if ram_bytes < MIN_LZ4_ARCHIVE_RAM_BYTES {
                    SnapshotCodecMode::RawSparse
                } else {
                    SnapshotCodecMode::Lz4Chunked
                }
            }
        };

        let chunk_bytes = select_chunk_bytes(ram_bytes, hw.page_size);
        let max_workers = match chip_class {
            ChipClass::SmallSbc => hw
                .total_cpus
                .saturating_sub(1)
                .clamp(1, SMALL_SBC_MAX_WORKERS),
            ChipClass::Heterogeneous => {
                // Cap worker count (without forcing thread affinity) so host IRQ/I/O cores
                // remain available: subtract 1 when CPU 0 is a P-core on big.LITTLE hosts;
                // on multi-tier chips where the second tier outnumbers tier 0 (e.g., 6+12
                // Apple Silicon), scale up to max(perf_cpus, total_cpus / 2) within cap.
                let usable = if hw.cpu0_is_perf && hw.perf_cpus > 1 {
                    hw.perf_cpus - 1
                } else if !hw.cpu0_is_perf && hw.eff_cpus > hw.perf_cpus {
                    hw.perf_cpus.max(hw.total_cpus / 2).max(1)
                } else {
                    hw.perf_cpus.max(1)
                };
                usable.clamp(1, MAX_CODEC_WORKERS)
            }
            ChipClass::HighCoreDesktopOrServer => {
                let usable = hw.perf_cpus.max(hw.total_cpus / 2).max(1);
                usable.clamp(1, MAX_CODEC_WORKERS)
            }
        };

        // Never spawn idle workers beyond the chunk count of the guest RAM.
        let chunk_count = if ram_bytes == 0 {
            1usize
        } else {
            usize::try_from(ram_bytes.div_ceil(chunk_bytes as u64)).unwrap_or(usize::MAX)
        };
        let worker_threads = if chunk_count <= 1 {
            1
        } else {
            max_workers.min(chunk_count).max(1)
        };

        Self {
            mode,
            target,
            chip_class,
            zero_scan: hw.simd_scanner,
            hw_crc32c: hw.hw_crc32c,
            chunk_bytes,
            worker_threads,
            incompressible_bailout: true,
        }
    }

    /// Probes the local host and resolves the policy for `(target, ram_bytes)`.
    pub fn for_local_host(target: TransferTarget, ram_bytes: u64) -> Self {
        let hw = HardwareProfile::probe();
        Self::resolve(&hw, target, ram_bytes)
    }

    /// Applies explicit validated CLI overrides (`worker_threads`, `chunk_bytes`, `mode`).
    /// Fails closed if `TransferTarget::LocalFork` is combined with `SnapshotCodecMode::Lz4Chunked`.
    pub fn with_overrides(
        mut self,
        worker_threads: Option<usize>,
        chunk_bytes: Option<usize>,
        mode: Option<SnapshotCodecMode>,
    ) -> Result<Self, String> {
        if let Some(m) = mode {
            if self.target == TransferTarget::LocalFork && m == SnapshotCodecMode::Lz4Chunked {
                return Err(
                    "TransferTarget::LocalFork requires RawSparse mode to preserve zero-copy MAP_PRIVATE CoW fork"
                        .to_string(),
                );
            }
            self.mode = m;
        }
        if let Some(cb) = chunk_bytes {
            if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&cb) || !cb.is_power_of_two() {
                return Err(format!(
                    "invalid chunk_bytes {cb} (must be power of two in {MIN_CHUNK_BYTES}..={MAX_CHUNK_BYTES})"
                ));
            }
            self.chunk_bytes = cb;
        }
        if let Some(t) = worker_threads {
            if t == 0 || t > 64 {
                return Err(format!("invalid worker_threads {t} (must be 1..=64)"));
            }
            self.worker_threads = t;
        }
        Ok(self)
    }

    /// Formats a compact JSON representation for CLI diagnostics.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"mode\":\"{}\",\"target\":\"{}\",\"chip_class\":\"{}\",\"zero_scan\":\"{}\",\"hw_crc32c\":{},\"chunk_bytes\":{},\"worker_threads\":{},\"incompressible_bailout\":{}}}",
            self.mode.as_str(),
            self.target.as_str(),
            self.chip_class.as_str(),
            self.zero_scan.as_str(),
            self.hw_crc32c,
            self.chunk_bytes,
            self.worker_threads,
            self.incompressible_bailout,
        )
    }
}

/// Selects a power-of-two chunk byte size aligned to `page_size`:
/// - `>= 2 MiB` RAM -> `2 MiB` default (optimal L2/LLC fit + fine work-stealing granularity)
/// - `< 2 MiB` RAM -> clamped down to power-of-two in `[64 KiB, 2 MiB]` so small VMs stay parallel.
pub fn select_chunk_bytes(ram_bytes: u64, page_size: usize) -> usize {
    let page = normalize_page_size(page_size);
    let min_chunk = MIN_CHUNK_BYTES.max(page);
    if ram_bytes == 0 {
        return DEFAULT_CHUNK_BYTES.max(min_chunk);
    }
    let chosen = if ram_bytes >= (DEFAULT_CHUNK_BYTES as u64) * 2 {
        DEFAULT_CHUNK_BYTES
    } else if ram_bytes <= min_chunk as u64 {
        min_chunk
    } else {
        let half = (ram_bytes / 2) as usize;
        half.next_power_of_two().clamp(min_chunk, DEFAULT_CHUNK_BYTES)
    };
    // Ensure total chunks stay within KLSN `MAX_CHUNKS` (262_144) for very large (>512 GiB) RAM.
    let mut c = chosen;
    while ram_bytes.div_ceil(c as u64) > 262_144 && c < MAX_CHUNK_BYTES {
        c *= 2;
    }
    c
}

fn normalize_page_size(page_size: usize) -> usize {
    if (4096..=65536).contains(&page_size) && page_size.is_power_of_two() {
        page_size
    } else {
        4096
    }
}

fn probe_host_page_size() -> usize {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw > 0 {
        normalize_page_size(raw as usize)
    } else {
        4096
    }
}

fn probe_hw_crc32c() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("crc")
    }
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("sse4.2")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        false
    }
}

#[cfg(target_os = "macos")]
fn sysctl_u32(name: &[u8]) -> Option<usize> {
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&mut val as *mut u32).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len == std::mem::size_of::<u32>() && val > 0 {
        Some(val as usize)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_cpu_profile(
    simd_scanner: SimdScannerKind,
    hw_crc32c: bool,
    page_size: usize,
) -> Option<HardwareProfile> {
    let total = sysctl_u32(b"hw.ncpu\0")?;
    let p_cores = sysctl_u32(b"hw.perflevel0.physicalcpu\0").unwrap_or(total);
    let e_cores = sysctl_u32(b"hw.perflevel1.physicalcpu\0").unwrap_or(0);
    let (perf_cpus, eff_cpus) = if p_cores + e_cores == total && e_cores > 0 {
        (p_cores.max(1), e_cores)
    } else {
        (total, 0)
    };
    Some(HardwareProfile {
        total_cpus: total,
        perf_cpus,
        eff_cpus,
        is_heterogeneous: eff_cpus > 0,
        cpu0_is_perf: false,
        simd_scanner,
        hw_crc32c,
        page_size,
    })
}
