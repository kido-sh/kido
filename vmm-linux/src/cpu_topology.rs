//! Host heterogeneous CPU topology classification and vCPU affinity planning.
//!
//! Probes Linux sysfs (`/sys/devices/system/cpu/cpuN/`) and process affinity masks
//! (`sched_getaffinity`) to group online, schedulable host CPUs into fastest-first
//! performance levels (`PerfLevel`), distinguish performance-class cores from
//! efficiency/in-order cores across 1-, 2-, 3-, and 4+-level SoCs, and build
//! guest vCPU vs host I/O and GPU worker pinning plans.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

const MAX_CPU_ID: usize = 1023;
const MAX_CPU_RANGE: usize = 1024;

/// Cores strictly below 65% of peak normalized capacity (or peak frequency when
/// capacity is unavailable) are classified as efficiency cores.
const EFFICIENCY_CAPACITY_PCT: u64 = 65;

/// Secondary frequency fallback threshold used only when both `cpu_capacity` and
/// `midr_el1` are absent and no slower level already fell below 65%.
const EFFICIENCY_FREQ_FALLBACK_PCT: u64 = 80;

/// ARM64 `MIDR_EL1` implementer + part number pair (`(implementer, partnum)`).
pub type MidrPartKey = (u8, u16);

/// Per-CPU topology and performance attributes probed from Linux sysfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCpuInfo {
    /// Linux logical CPU ID (`cpuN`).
    pub cpu_id: usize,
    /// True when the CPU is online (`online` != 0, or file absent as on boot CPU 0).
    pub online: bool,
    /// True when the CPU is allowed by the current process affinity mask.
    pub schedulable: bool,
    /// Raw ARM64 `MIDR_EL1` register value (`regs/identification/midr_el1`).
    pub midr: Option<u64>,
    /// Normalized scheduler capacity (`cpu_capacity`), if present and non-zero.
    pub capacity: Option<u32>,
    /// Maximum frequency in kHz (`cpufreq/cpuinfo_max_freq`), if present and non-zero.
    pub max_freq_khz: Option<u32>,
    /// Hardware cluster identifier (`topology/cluster_id`), if present.
    pub cluster_id: Option<u32>,
    /// SMT / hardware thread sibling CPU IDs (`core_cpus_list` or `thread_siblings_list`).
    pub core_siblings: Vec<usize>,
}

impl HostCpuInfo {
    /// Constructs an online, schedulable CPU record with minimal required fields.
    pub fn online_cpu(
        cpu_id: usize,
        midr: Option<u64>,
        capacity: Option<u32>,
        max_freq_khz: Option<u32>,
    ) -> Self {
        Self {
            cpu_id,
            online: true,
            schedulable: true,
            midr,
            capacity: capacity.filter(|&v| v > 0),
            max_freq_khz: max_freq_khz.filter(|&v| v > 0),
            cluster_id: None,
            core_siblings: vec![cpu_id],
        }
    }

    /// True if this CPU is both online and permitted by the process affinity mask.
    pub fn is_active(&self) -> bool {
        self.online && self.schedulable
    }

    /// Extracts `(implementer, partnum)` from `MIDR_EL1`, masking stepping/revision bits.
    pub fn midr_part_key(&self) -> Option<MidrPartKey> {
        self.midr
            .map(|m| (((m >> 24) & 0xff) as u8, ((m >> 4) & 0xfff) as u16))
    }
}

/// High-level performance class of a discovered CPU level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfClass {
    /// Performance-class cores (prime/big out-of-order cores, or homogeneous host).
    Performance,
    /// Efficiency/little cores (in-order or lower-capacity cores reserved for host tasks).
    Efficiency,
}

impl PerfClass {
    pub fn short_label(self) -> &'static str {
        match self {
            PerfClass::Performance => "P",
            PerfClass::Efficiency => "E",
        }
    }
}

/// A distinct host CPU performance level grouped by `(midr_part_key, capacity, max_freq_khz)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfLevel {
    /// Fastest-first rank (`0` is fastest/prime; increasing values are slower).
    pub rank: usize,
    /// Performance vs efficiency classification.
    pub class: PerfClass,
    /// Sorted list of online and schedulable Linux CPU IDs in this level.
    pub cpus: Vec<usize>,
    /// ARM64 `(implementer, partnum)` from `MIDR_EL1`, if present.
    pub midr_part_key: Option<MidrPartKey>,
    /// Normalized scheduler capacity (`cpu_capacity`), if present.
    pub capacity: Option<u32>,
    /// Maximum frequency in kHz, if present.
    pub max_freq_khz: Option<u32>,
    /// Distinct hardware cluster IDs observed in this level (sorted, deduplicated).
    pub cluster_ids: Vec<u32>,
}

/// Classified host CPU topology built from online and schedulable CPUs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCpuTopology {
    /// All probed host CPUs (including offline or non-schedulable entries), sorted by `cpu_id`.
    pub all_cpus: Vec<HostCpuInfo>,
    /// Active performance levels ordered fastest-first (`rank = 0` is fastest).
    pub perf_levels: Vec<PerfLevel>,
}

/// Guest vCPU pinning policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinPolicy {
    /// Reserve CPU 0 (boot/IRQ housekeeping) and all efficiency levels for host/I/O/worker;
    /// allocate guest vCPUs fastest-level-first across remaining performance cores.
    Auto,
    /// Allow using CPU 0 when it is a performance core; allocate guest vCPUs fastest-level-first
    /// across all performance cores and place host/I/O/worker on efficiency cores.
    AllPcores,
    /// Explicit caller-supplied host CPU list.
    Explicit(Vec<usize>),
    /// Disable automatic CPU pinning.
    None,
}

impl PinPolicy {
    /// Parses a `--pin-cpus` specification (`auto`, `all-pcores`, `none`, or a CPU list).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty CPU pin specification".to_string());
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "auto" => Ok(PinPolicy::Auto),
            "all-pcores" | "pcores" => Ok(PinPolicy::AllPcores),
            "none" | "off" => Ok(PinPolicy::None),
            _ => parse_cpu_list(trimmed).map(PinPolicy::Explicit),
        }
    }

    pub fn label(&self) -> String {
        match self {
            PinPolicy::Auto => "auto".to_string(),
            PinPolicy::AllPcores => "all-pcores".to_string(),
            PinPolicy::None => "none".to_string(),
            PinPolicy::Explicit(cpus) => format!("explicit({})", format_cpu_list_compact(cpus)),
        }
    }
}

/// Resolved guest vCPU, host I/O, and GPU worker CPU affinity plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuPinPlan {
    /// Policy that produced this plan.
    pub policy: PinPolicy,
    /// Host CPUs assigned to guest vCPUs in fastest-level-first allocation order.
    pub guest_vcpu_cpus: Vec<usize>,
    /// Per-vCPU affinity mask (`per_vcpu_masks[vcpu_idx]` for `vcpu-{vcpu_idx}`).
    pub per_vcpu_masks: Vec<Vec<usize>>,
    /// Host CPUs reserved for the VMM process and background host I/O threads.
    pub host_io_cpus: Vec<usize>,
    /// Host CPUs recommended for GPU/Vulkan worker subprocesses when not overridden.
    pub worker_cpus: Vec<usize>,
    /// True if guest CPUs mix performance and efficiency cores (only possible via explicit lists).
    pub mixed_tiers: bool,
    /// True if CPU 0 was reserved for host housekeeping.
    pub reserved_cpu0: bool,
}

impl VcpuPinPlan {
    /// Formats a single-line summary of the probed topology and planned pinning.
    pub fn format_summary(
        &self,
        topology: &HostCpuTopology,
        effective_worker_cpus: &[usize],
        effective_io_cpus: &[usize],
    ) -> String {
        let levels = topology.format_levels_summary();
        let guest = format_cpu_order(&self.guest_vcpu_cpus);
        let host_io = format_cpu_list_compact(effective_io_cpus);
        let worker = format_cpu_list_compact(effective_worker_cpus);
        let mode = if self.per_vcpu_masks.iter().all(|m| m.len() == 1)
            && !self.per_vcpu_masks.is_empty()
        {
            "1:1"
        } else if self.guest_vcpu_cpus.is_empty() {
            "unpinned"
        } else {
            "pool"
        };
        format!(
            "cpu topology: {} level(s) [{}] | policy={} vcpus={} mode={} -> guest=[{}] host_io=[{}] worker=[{}]",
            topology.perf_levels.len(),
            levels,
            self.policy.label(),
            self.per_vcpu_masks.len(),
            mode,
            guest,
            host_io,
            worker,
        )
    }
}

/// Parses a comma-separated Linux CPU list with optional ranges (e.g. `"0,1,6-11"`).
pub fn parse_cpu_list(spec: &str) -> Result<Vec<usize>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty CPU list".to_string());
    }
    let mut set = BTreeSet::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err(format!("empty entry in CPU list '{spec}'"));
        }
        if let Some((lo_s, hi_s)) = p.split_once('-') {
            let lo: usize = lo_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid CPU range '{p}'"))?;
            let hi: usize = hi_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid CPU range '{p}'"))?;
            if hi < lo || hi > MAX_CPU_ID || hi - lo >= MAX_CPU_RANGE {
                return Err(format!("invalid CPU range '{p}'"));
            }
            for id in lo..=hi {
                set.insert(id);
            }
        } else {
            let id: usize = p.parse().map_err(|_| format!("invalid CPU id '{p}'"))?;
            if id > MAX_CPU_ID {
                return Err(format!("CPU id {id} exceeds max {MAX_CPU_ID}"));
            }
            set.insert(id);
        }
    }
    Ok(set.into_iter().collect())
}

/// Formats a sorted CPU set compactly using ranges (e.g. `"0,2-5"`).
pub fn format_cpu_list_compact(cpus: &[usize]) -> String {
    if cpus.is_empty() {
        return String::new();
    }
    let mut sorted = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < sorted.len() {
        if !out.is_empty() {
            out.push(',');
        }
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end + 1 {
            i += 1;
            end = sorted[i];
        }
        if end == start {
            let _ = write!(out, "{start}");
        } else if end == start + 1 {
            let _ = write!(out, "{start},{end}");
        } else {
            let _ = write!(out, "{start}-{end}");
        }
        i += 1;
    }
    out
}

/// Formats an ordered CPU allocation list preserving allocation order (e.g. `"1,10,11,6"`).
pub fn format_cpu_order(cpus: &[usize]) -> String {
    cpus.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Coarse ARM64 microarchitecture rank derived from `MIDR_EL1` `(implementer, partnum)`.
///
/// Returns:
/// - `3`: Prime ultra-wide out-of-order cores (Cortex-X / Neoverse V)
/// - `2`: Performance big out-of-order cores (Cortex-A7x/A7xx / Neoverse N)
/// - `1`: Efficiency in-order little cores (Cortex-A3x/A5x/A5xx)
/// - `0`: Unknown or non-ARM implementer (classified via capacity/frequency)
pub fn arm_midr_class(midr_part_key: Option<MidrPartKey>) -> u8 {
    let Some((implementer, part)) = midr_part_key else {
        return 0;
    };
    if implementer != 0x41 {
        return 0;
    }
    match part {
        // Little / in-order efficiency cores:
        // Cortex-A53, A35, A55, A510, A520, A320
        0xd03 | 0xd04 | 0xd05 | 0xd46 | 0xd80 | 0xd8f => 1,
        // Big / performance out-of-order cores:
        // Cortex-A57, A72, A73, A75, A76, Neoverse N1, A77, A78, A78AE,
        // A710, Neoverse N2, A78C, A715, A720, A725, Neoverse N3
        0xd07 | 0xd08 | 0xd09 | 0xd0a | 0xd0b | 0xd0c | 0xd0d | 0xd41 | 0xd42 | 0xd47 | 0xd49
        | 0xd4b | 0xd4d | 0xd81 | 0xd87 | 0xd8e => 2,
        // Prime / ultra-wide out-of-order cores:
        // Neoverse V1, Cortex-X1, X2, X3, Neoverse V2, X4, Neoverse V3, X925
        0xd40 | 0xd44 | 0xd48 | 0xd4e | 0xd4f | 0xd82 | 0xd84 | 0xd85 => 3,
        _ => 0,
    }
}

impl HostCpuTopology {
    /// Classifies a list of probed host CPUs into fastest-first `PerfLevel`s.
    ///
    /// Only CPUs with `online && schedulable` participate in `perf_levels`.
    pub fn from_cpus(mut cpus: Vec<HostCpuInfo>) -> Self {
        cpus.sort_by_key(|c| c.cpu_id);
        cpus.dedup_by_key(|c| c.cpu_id);

        type GroupKey = (Option<MidrPartKey>, Option<u32>, Option<u32>);
        let mut groups: BTreeMap<GroupKey, Vec<&HostCpuInfo>> = BTreeMap::new();
        for cpu in &cpus {
            if !cpu.is_active() {
                continue;
            }
            let key: GroupKey = (
                cpu.midr_part_key(),
                cpu.capacity.filter(|&v| v > 0),
                cpu.max_freq_khz.filter(|&v| v > 0),
            );
            groups.entry(key).or_default().push(cpu);
        }

        let mut levels: Vec<PerfLevel> = groups
            .into_iter()
            .map(|((midr_part_key, capacity, max_freq_khz), members)| {
                let mut cpu_ids: Vec<usize> = members.iter().map(|c| c.cpu_id).collect();
                cpu_ids.sort_unstable();
                cpu_ids.dedup();
                let mut cluster_ids: Vec<u32> =
                    members.iter().filter_map(|c| c.cluster_id).collect();
                cluster_ids.sort_unstable();
                cluster_ids.dedup();
                PerfLevel {
                    rank: 0,
                    class: PerfClass::Performance,
                    cpus: cpu_ids,
                    midr_part_key,
                    capacity,
                    max_freq_khz,
                    cluster_ids,
                }
            })
            .collect();

        if levels.is_empty() {
            return Self {
                all_cpus: cpus,
                perf_levels: levels,
            };
        }

        let all_have_capacity = levels.iter().all(|l| l.capacity.is_some());
        let all_have_freq = levels.iter().all(|l| l.max_freq_khz.is_some());

        // Rank fastest-first using fallback chain:
        // capacity (when uniformly available) -> ARM MIDR microarch class + max_freq_khz -> max_freq_khz.
        levels.sort_by(|a, b| {
            let cmp = if all_have_capacity {
                b.capacity
                    .unwrap_or(0)
                    .cmp(&a.capacity.unwrap_or(0))
                    .then_with(|| {
                        arm_midr_class(b.midr_part_key).cmp(&arm_midr_class(a.midr_part_key))
                    })
                    .then_with(|| b.max_freq_khz.unwrap_or(0).cmp(&a.max_freq_khz.unwrap_or(0)))
            } else {
                arm_midr_class(b.midr_part_key)
                    .cmp(&arm_midr_class(a.midr_part_key))
                    .then_with(|| b.max_freq_khz.unwrap_or(0).cmp(&a.max_freq_khz.unwrap_or(0)))
                    .then_with(|| b.capacity.unwrap_or(0).cmp(&a.capacity.unwrap_or(0)))
            };
            cmp.then_with(|| b.cpus.len().cmp(&a.cpus.len()))
                .then_with(|| a.cpus.first().cmp(&b.cpus.first()))
        });

        for (idx, lvl) in levels.iter_mut().enumerate() {
            lvl.rank = idx;
        }

        // Classify Performance vs Efficiency across all discovered levels.
        if levels.len() >= 2 {
            let top_cap = levels[0].capacity.map(u64::from);
            let top_freq = levels[0].max_freq_khz.map(u64::from);
            let top_midr = levels[0].midr_part_key;
            let top_arm_class = arm_midr_class(top_midr);

            for lvl in levels.iter_mut().skip(1) {
                let arm_cls = arm_midr_class(lvl.midr_part_key);
                let is_known_little = arm_cls == 1 && top_arm_class >= 2;
                let low_capacity = all_have_capacity
                    && top_cap.is_some_and(|mc| {
                        u64::from(lvl.capacity.unwrap_or(0)).saturating_mul(100)
                            < mc.saturating_mul(EFFICIENCY_CAPACITY_PCT)
                    });
                let low_freq_no_cap = !all_have_capacity
                    && all_have_freq
                    && top_freq.is_some_and(|mf| {
                        u64::from(lvl.max_freq_khz.unwrap_or(0)).saturating_mul(100)
                            < mf.saturating_mul(EFFICIENCY_CAPACITY_PCT)
                    });
                // Non-ARM or unknown MIDR implementers without cpu_capacity: a distinct
                // slower MIDR part running at a lower frequency is treated as efficiency.
                let distinct_unknown_slower_midr = !all_have_capacity
                    && arm_cls == 0
                    && top_arm_class == 0
                    && top_midr.is_some()
                    && lvl.midr_part_key.is_some()
                    && lvl.midr_part_key != top_midr
                    && top_freq.is_some_and(|mf| u64::from(lvl.max_freq_khz.unwrap_or(0)) < mf);

                if is_known_little || low_capacity || low_freq_no_cap || distinct_unknown_slower_midr
                {
                    lvl.class = PerfClass::Efficiency;
                }
            }

            // Secondary fallback when both cpu_capacity and midr_el1 are absent across the
            // system (for example freq-only sysfs on big.LITTLE or hybrid x86 hosts):
            // if no level fell below 65%, classify levels strictly below 80% of max freq
            // as efficiency so 2.4 GHz vs 1.8 GHz (75%) still separates cleanly without
            // misclassifying tight P-core frequency bins (e.g. 2.6 GHz vs 2.4 GHz = 92%).
            let any_midr = levels.iter().any(|l| l.midr_part_key.is_some());
            let any_efficiency = levels.iter().any(|l| l.class == PerfClass::Efficiency);
            if !all_have_capacity && !any_midr && !any_efficiency && all_have_freq {
                if let Some(mf) = top_freq.filter(|&v| v > 0) {
                    for lvl in levels.iter_mut().skip(1) {
                        if u64::from(lvl.max_freq_khz.unwrap_or(0)).saturating_mul(100)
                            < mf.saturating_mul(EFFICIENCY_FREQ_FALLBACK_PCT)
                        {
                            lvl.class = PerfClass::Efficiency;
                        }
                    }
                }
            }
        }

        Self {
            all_cpus: cpus,
            perf_levels: levels,
        }
    }

    /// Returns all active (online and schedulable) CPU IDs sorted ascending.
    pub fn active_cpus(&self) -> Vec<usize> {
        let mut out: Vec<usize> = self
            .perf_levels
            .iter()
            .flat_map(|l| l.cpus.iter().copied())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Returns all `PerfClass::Performance` CPUs ordered fastest-level-first.
    pub fn performance_cpus_ranked(&self) -> Vec<usize> {
        self.perf_levels
            .iter()
            .filter(|l| l.class == PerfClass::Performance)
            .flat_map(|l| l.cpus.iter().copied())
            .collect()
    }

    /// Returns all `PerfClass::Efficiency` CPUs ordered fastest-level-first.
    pub fn efficiency_cpus_ranked(&self) -> Vec<usize> {
        self.perf_levels
            .iter()
            .filter(|l| l.class == PerfClass::Efficiency)
            .flat_map(|l| l.cpus.iter().copied())
            .collect()
    }

    /// Returns all `PerfClass::Performance` CPUs sorted by CPU ID.
    pub fn performance_cpus_sorted(&self) -> Vec<usize> {
        let mut out = self.performance_cpus_ranked();
        out.sort_unstable();
        out
    }

    /// Returns all `PerfClass::Efficiency` CPUs sorted by CPU ID.
    pub fn efficiency_cpus_sorted(&self) -> Vec<usize> {
        let mut out = self.efficiency_cpus_ranked();
        out.sort_unstable();
        out
    }

    /// True when the active host CPUs include both performance and efficiency classes.
    pub fn is_heterogeneous(&self) -> bool {
        self.perf_levels
            .iter()
            .any(|l| l.class == PerfClass::Performance)
            && self
                .perf_levels
                .iter()
                .any(|l| l.class == PerfClass::Efficiency)
    }

    /// True when more than one distinct performance level was discovered.
    pub fn has_multiple_perf_levels(&self) -> bool {
        self.perf_levels.len() > 1
    }

    /// Looks up the `PerfClass` for an active host CPU ID.
    pub fn class_for_cpu(&self, cpu_id: usize) -> Option<PerfClass> {
        self.perf_levels
            .iter()
            .find(|l| l.cpus.binary_search(&cpu_id).is_ok())
            .map(|l| l.class)
    }

    /// Counts `(performance_count, efficiency_count)` among the given host CPU IDs.
    pub fn count_classes(&self, cpus: &[usize]) -> (usize, usize) {
        let mut perf = 0usize;
        let mut eff = 0usize;
        for &id in cpus {
            match self.class_for_cpu(id) {
                Some(PerfClass::Performance) => perf += 1,
                Some(PerfClass::Efficiency) => eff += 1,
                None => {}
            }
        }
        (perf, eff)
    }

    /// Selects the performance-class subset of `io_cpus` (ordered fastest-first) when
    /// `io_cpus` mixes reserved performance core(s) with efficiency cores, so latency-sensitive
    /// host I/O workers (such as VirtIO-Blk) stay off slow in-order efficiency cores without
    /// encroaching on guest vCPU cores. Returns `io_cpus` unchanged otherwise.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn fast_io_subset(&self, io_cpus: &[usize]) -> Vec<usize> {
        if io_cpus.len() <= 1 || !self.is_heterogeneous() {
            return io_cpus.to_vec();
        }
        let perf_subset: Vec<usize> = self
            .performance_cpus_ranked()
            .into_iter()
            .filter(|id| io_cpus.contains(id))
            .collect();
        if !perf_subset.is_empty() && perf_subset.len() < io_cpus.len() {
            perf_subset
        } else {
            io_cpus.to_vec()
        }
    }

    /// Formats a concise ASCII summary of all active performance levels.
    pub fn format_levels_summary(&self) -> String {
        if self.perf_levels.is_empty() {
            return "none".to_string();
        }
        let mut parts = Vec::with_capacity(self.perf_levels.len());
        for lvl in &self.perf_levels {
            let mut s = format!(
                "L{}({}):{}",
                lvl.rank,
                lvl.class.short_label(),
                format_cpu_list_compact(&lvl.cpus)
            );
            if let Some(khz) = lvl.max_freq_khz {
                let _ = write!(s, "@{}MHz", khz / 1000);
            }
            if let Some(cap) = lvl.capacity {
                let _ = write!(s, "/cap{cap}");
            }
            if let Some((imp, part)) = lvl.midr_part_key {
                let _ = write!(s, "/midr{imp:02x}:{part:03x}");
            }
            parts.push(s);
        }
        parts.join("; ")
    }
}

/// Computes a smart guest vCPU vs host I/O and GPU worker pinning plan.
///
/// - `PinPolicy::Auto`: reserves CPU 0 (boot/IRQ housekeeping) and all efficiency
///   levels for host OS, VMM I/O threads, and GPU workers; allocates guest vCPUs
///   fastest-level-first across remaining performance cores. On homogeneous hosts,
///   reserves CPU 0 when `num_vcpus < active_cores` and uses all cores when
///   `num_vcpus >= active_cores`. Never mixes efficiency cores into the guest pool.
/// - `PinPolicy::AllPcores`: allows using CPU 0 if it is a performance core; allocates
///   guest vCPUs fastest-level-first across all performance cores and places host I/O
///   and GPU workers on efficiency cores (or unused performance cores if homogeneous).
/// - `PinPolicy::Explicit(list)`: honors the exact caller-supplied CPU list (1:1 when
///   `list.len() >= num_vcpus`, shared mask otherwise) and flags `mixed_tiers` if the
///   explicit list mixes performance and efficiency cores.
/// - `PinPolicy::None`: leaves all vCPU, host I/O, and worker threads unpinned.
pub fn plan_vcpu_pinning(
    topology: &HostCpuTopology,
    num_vcpus: usize,
    policy: &PinPolicy,
) -> VcpuPinPlan {
    let active = topology.active_cpus();

    match policy {
        PinPolicy::None => VcpuPinPlan {
            policy: PinPolicy::None,
            guest_vcpu_cpus: Vec::new(),
            per_vcpu_masks: vec![Vec::new(); num_vcpus],
            host_io_cpus: Vec::new(),
            worker_cpus: Vec::new(),
            mixed_tiers: false,
            reserved_cpu0: false,
        },
        PinPolicy::Explicit(explicit_cpus) => {
            let (p_cnt, e_cnt) = topology.count_classes(explicit_cpus);
            let mixed_tiers = p_cnt > 0 && e_cnt > 0;
            let per_vcpu_masks = if num_vcpus == 0 {
                Vec::new()
            } else if explicit_cpus.len() >= num_vcpus {
                (0..num_vcpus).map(|i| vec![explicit_cpus[i]]).collect()
            } else {
                vec![explicit_cpus.clone(); num_vcpus]
            };
            let host_io_cpus: Vec<usize> = active
                .iter()
                .copied()
                .filter(|id| !explicit_cpus.contains(id))
                .collect();
            let reserved_cpu0 = active.contains(&0) && !explicit_cpus.contains(&0);
            VcpuPinPlan {
                policy: PinPolicy::Explicit(explicit_cpus.clone()),
                guest_vcpu_cpus: explicit_cpus.clone(),
                per_vcpu_masks,
                host_io_cpus,
                worker_cpus: Vec::new(),
                mixed_tiers,
                reserved_cpu0,
            }
        }
        PinPolicy::Auto | PinPolicy::AllPcores => {
            let perf_ranked = topology.performance_cpus_ranked();
            if perf_ranked.is_empty() || num_vcpus == 0 {
                return VcpuPinPlan {
                    policy: policy.clone(),
                    guest_vcpu_cpus: Vec::new(),
                    per_vcpu_masks: vec![Vec::new(); num_vcpus],
                    host_io_cpus: Vec::new(),
                    worker_cpus: Vec::new(),
                    mixed_tiers: false,
                    reserved_cpu0: false,
                };
            }

            let heterogeneous = topology.is_heterogeneous();
            let reserve_cpu0 = matches!(policy, PinPolicy::Auto)
                && perf_ranked.contains(&0)
                && perf_ranked.len() > 1
                && (heterogeneous || num_vcpus < perf_ranked.len());

            let candidate_pcores: Vec<usize> = if reserve_cpu0 {
                perf_ranked.into_iter().filter(|&id| id != 0).collect()
            } else {
                perf_ranked
            };

            let (guest_vcpu_cpus, per_vcpu_masks) = if num_vcpus <= candidate_pcores.len() {
                let selected: Vec<usize> = candidate_pcores[..num_vcpus].to_vec();
                let masks = selected.iter().map(|&id| vec![id]).collect();
                (selected, masks)
            } else {
                // Keep oversubscribed vCPUs strictly inside the performance pool;
                // never silently spill into slow efficiency/in-order cores.
                let masks = vec![candidate_pcores.clone(); num_vcpus];
                (candidate_pcores.clone(), masks)
            };

            // Reserved host CPUs = CPU 0 (when reserved or already an efficiency core)
            // plus all efficiency-class CPUs. Fall back to unused active CPUs when no
            // reserved host CPUs exist (e.g. AllPcores on a homogeneous host with spare cores).
            let mut host_cpus: Vec<usize> = active
                .iter()
                .copied()
                .filter(|id| !candidate_pcores.contains(id))
                .collect();
            if host_cpus.is_empty() {
                host_cpus = active
                    .iter()
                    .copied()
                    .filter(|id| !guest_vcpu_cpus.contains(id))
                    .collect();
            }

            let reserved_cpu0 = active.contains(&0) && !guest_vcpu_cpus.contains(&0);
            VcpuPinPlan {
                policy: policy.clone(),
                guest_vcpu_cpus,
                per_vcpu_masks,
                host_io_cpus: host_cpus.clone(),
                worker_cpus: host_cpus,
                mixed_tiers: false,
                reserved_cpu0,
            }
        }
    }
}

/// Computes a default pool-mode pinning plan for when `--pin-cpus` is omitted.
///
/// - On homogeneous hosts, returns an unpinned plan so concurrent microVMs keep full
///   kernel scheduler freedom.
/// - On heterogeneous hosts, reserves CPU 0 and all efficiency levels for host I/O and
///   GPU workers while giving every vCPU the full pure-performance pool mask so
///   concurrent microVMs balance across performance cores without ever touching slow
///   efficiency cores.
pub fn plan_vcpu_pinning_default_pool(
    topology: &HostCpuTopology,
    num_vcpus: usize,
) -> VcpuPinPlan {
    if !topology.is_heterogeneous() || num_vcpus == 0 {
        return VcpuPinPlan {
            policy: PinPolicy::Auto,
            guest_vcpu_cpus: Vec::new(),
            per_vcpu_masks: vec![Vec::new(); num_vcpus],
            host_io_cpus: Vec::new(),
            worker_cpus: Vec::new(),
            mixed_tiers: false,
            reserved_cpu0: false,
        };
    }

    let active = topology.active_cpus();
    let perf_ranked = topology.performance_cpus_ranked();
    let reserve_cpu0 = perf_ranked.contains(&0) && perf_ranked.len() > 1;
    let candidate_pcores: Vec<usize> = if reserve_cpu0 {
        perf_ranked.into_iter().filter(|&id| id != 0).collect()
    } else {
        perf_ranked
    };
    let host_cpus: Vec<usize> = active
        .iter()
        .copied()
        .filter(|id| !candidate_pcores.contains(id))
        .collect();
    let reserved_cpu0 = active.contains(&0) && !candidate_pcores.contains(&0);

    VcpuPinPlan {
        policy: PinPolicy::Auto,
        guest_vcpu_cpus: candidate_pcores.clone(),
        per_vcpu_masks: vec![candidate_pcores; num_vcpus],
        host_io_cpus: host_cpus.clone(),
        worker_cpus: host_cpus,
        mixed_tiers: false,
        reserved_cpu0,
    }
}

fn read_sysfs_u64(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn read_sysfs_u32(path: &Path) -> Option<u32> {
    read_sysfs_u64(path).and_then(|v| u32::try_from(v).ok())
}

/// Probes host CPU topology from a sysfs root (normally `"/"`), optionally filtering
/// `schedulable` against a process affinity CPU list.
pub fn probe_host_cpu_topology_at(root: &Path, allowed_cpus: Option<&[usize]>) -> HostCpuTopology {
    let cpu_root = root.join("sys/devices/system/cpu");
    let Ok(entries) = fs::read_dir(&cpu_root) else {
        return HostCpuTopology::default();
    };

    let mut cpu_ids: Vec<usize> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            let suffix = s.strip_prefix("cpu")?;
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            suffix.parse::<usize>().ok()
        })
        .collect();
    cpu_ids.sort_unstable();
    cpu_ids.dedup();

    let allowed_set: Option<BTreeSet<usize>> =
        allowed_cpus.map(|list| list.iter().copied().collect());

    let mut cpus = Vec::with_capacity(cpu_ids.len());
    for id in cpu_ids {
        let dir = cpu_root.join(format!("cpu{id}"));
        let online = match fs::read_to_string(dir.join("online")) {
            Ok(raw) => raw.trim() != "0",
            Err(_) => true,
        };
        let schedulable = allowed_set.as_ref().is_none_or(|set| set.contains(&id));
        let midr = read_sysfs_u64(&dir.join("regs/identification/midr_el1"));
        let capacity = read_sysfs_u32(&dir.join("cpu_capacity")).filter(|&v| v > 0);
        let max_freq_khz = read_sysfs_u32(&dir.join("cpufreq/cpuinfo_max_freq"))
            .filter(|&v| v > 0)
            .or_else(|| read_sysfs_u32(&dir.join("cpufreq/scaling_max_freq")).filter(|&v| v > 0));
        let cluster_id = read_sysfs_u32(&dir.join("topology/cluster_id"));
        let core_siblings = fs::read_to_string(dir.join("topology/core_cpus_list"))
            .or_else(|_| fs::read_to_string(dir.join("topology/thread_siblings_list")))
            .ok()
            .and_then(|s| parse_cpu_list(&s).ok())
            .unwrap_or_else(|| vec![id]);

        cpus.push(HostCpuInfo {
            cpu_id: id,
            online,
            schedulable,
            midr,
            capacity,
            max_freq_khz,
            cluster_id,
            core_siblings,
        });
    }

    HostCpuTopology::from_cpus(cpus)
}

#[cfg(target_os = "linux")]
fn read_process_allowed_cpus() -> Option<Vec<usize>> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return None;
        }
        let mut out = Vec::new();
        for cpu in 0..(libc::CPU_SETSIZE as usize).min(MAX_CPU_ID + 1) {
            if libc::CPU_ISSET(cpu, &set) {
                out.push(cpu);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

/// Probes the live host CPU topology from Linux sysfs and `sched_getaffinity`.
///
/// Returns an empty `HostCpuTopology` on non-Linux hosts.
pub fn probe_host_cpu_topology() -> HostCpuTopology {
    #[cfg(target_os = "linux")]
    {
        let allowed = read_process_allowed_cpus();
        probe_host_cpu_topology_at(Path::new("/"), allowed.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostCpuTopology::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIDR_A55: u64 = 0x412f_d050;
    const MIDR_A76: u64 = 0x414f_d0b0;
    const MIDR_A520: u64 = 0x410f_d800;
    const MIDR_A720: u64 = 0x410f_d810;
    const MIDR_X4: u64 = 0x410f_d820;

    fn unique_tmp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "kido-cputopo-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn homogeneous_quad_core_auto_and_all_pcores_policies() {
        let cpus: Vec<HostCpuInfo> = (0..4)
            .map(|id| HostCpuInfo::online_cpu(id, Some(MIDR_A76), Some(1024), Some(2_400_000)))
            .collect();
        let topo = HostCpuTopology::from_cpus(cpus);

        assert!(!topo.is_heterogeneous());
        assert!(!topo.has_multiple_perf_levels());
        assert_eq!(topo.perf_levels.len(), 1);
        assert_eq!(topo.perf_levels[0].class, PerfClass::Performance);
        assert_eq!(topo.perf_levels[0].cpus, vec![0, 1, 2, 3]);

        // Auto with fewer vCPUs than host cores keeps CPU 0 for host housekeeping.
        let plan_3 = plan_vcpu_pinning(&topo, 3, &PinPolicy::Auto);
        assert_eq!(plan_3.guest_vcpu_cpus, vec![1, 2, 3]);
        assert_eq!(plan_3.per_vcpu_masks, vec![vec![1], vec![2], vec![3]]);
        assert_eq!(plan_3.host_io_cpus, vec![0]);
        assert_eq!(plan_3.worker_cpus, vec![0]);
        assert!(plan_3.reserved_cpu0);
        assert!(!plan_3.mixed_tiers);

        // Auto with vCPUs == host cores uses all 4 cores.
        let plan_4 = plan_vcpu_pinning(&topo, 4, &PinPolicy::Auto);
        assert_eq!(plan_4.guest_vcpu_cpus, vec![0, 1, 2, 3]);
        assert_eq!(
            plan_4.per_vcpu_masks,
            vec![vec![0], vec![1], vec![2], vec![3]]
        );
        assert!(plan_4.host_io_cpus.is_empty());
        assert!(!plan_4.reserved_cpu0);

        // Default pool mode on homogeneous hosts leaves vCPUs unpinned.
        let pool = plan_vcpu_pinning_default_pool(&topo, 2);
        assert!(pool.guest_vcpu_cpus.is_empty());
        assert_eq!(pool.per_vcpu_masks, vec![Vec::<usize>::new(), Vec::new()]);
    }

    #[test]
    fn two_level_big_little_excludes_efficiency_cores_and_places_host_on_little() {
        let mut cpus = Vec::new();
        for id in 0..4 {
            cpus.push(HostCpuInfo::online_cpu(
                id,
                Some(MIDR_A55),
                Some(446),
                Some(1_800_000),
            ));
        }
        for id in 4..8 {
            cpus.push(HostCpuInfo::online_cpu(
                id,
                Some(MIDR_A76),
                Some(1024),
                Some(2_400_000),
            ));
        }
        let topo = HostCpuTopology::from_cpus(cpus);

        assert!(topo.is_heterogeneous());
        assert_eq!(topo.perf_levels.len(), 2);
        assert_eq!(topo.perf_levels[0].rank, 0);
        assert_eq!(topo.perf_levels[0].class, PerfClass::Performance);
        assert_eq!(topo.perf_levels[0].cpus, vec![4, 5, 6, 7]);
        assert_eq!(topo.perf_levels[1].rank, 1);
        assert_eq!(topo.perf_levels[1].class, PerfClass::Efficiency);
        assert_eq!(topo.perf_levels[1].cpus, vec![0, 1, 2, 3]);

        // CPU 0 is already an efficiency core, so all 4 big cores are available in Auto.
        let plan = plan_vcpu_pinning(&topo, 4, &PinPolicy::Auto);
        assert_eq!(plan.guest_vcpu_cpus, vec![4, 5, 6, 7]);
        assert_eq!(
            plan.per_vcpu_masks,
            vec![vec![4], vec![5], vec![6], vec![7]]
        );
        assert_eq!(plan.host_io_cpus, vec![0, 1, 2, 3]);
        assert_eq!(plan.worker_cpus, vec![0, 1, 2, 3]);
        assert!(plan.reserved_cpu0);
        assert!(!plan.mixed_tiers);

        // Oversubscribing vCPUs beyond 4 keeps vCPUs inside the 4 big cores without mixing A55.
        let over = plan_vcpu_pinning(&topo, 6, &PinPolicy::Auto);
        assert_eq!(over.guest_vcpu_cpus, vec![4, 5, 6, 7]);
        assert_eq!(over.per_vcpu_masks.len(), 6);
        assert!(over
            .per_vcpu_masks
            .iter()
            .all(|m| m.as_slice() == [4, 5, 6, 7]));
        assert!(!over.mixed_tiers);
    }

    #[test]
    fn three_level_eight_big_four_little_auto_vs_all_pcores() {
        // 4x Cortex-A720 @ 2.6 GHz (including CPU 0) + 4x Cortex-A720 @ 2.4 GHz + 4x Cortex-A520 @ 1.8 GHz.
        let mut cpus = Vec::new();
        for id in [0, 1, 6, 7] {
            cpus.push(HostCpuInfo::online_cpu(
                id,
                Some(MIDR_A720),
                Some(1024),
                Some(2_600_000),
            ));
        }
        for id in [8, 9, 10, 11] {
            cpus.push(HostCpuInfo::online_cpu(
                id,
                Some(MIDR_A720),
                Some(905),
                Some(2_400_000),
            ));
        }
        for id in 2..=5 {
            cpus.push(HostCpuInfo::online_cpu(
                id,
                Some(MIDR_A520),
                Some(279),
                Some(1_800_000),
            ));
        }
        let topo = HostCpuTopology::from_cpus(cpus);

        assert!(topo.is_heterogeneous());
        assert_eq!(topo.perf_levels.len(), 3);
        assert_eq!(topo.perf_levels[0].class, PerfClass::Performance);
        assert_eq!(topo.perf_levels[0].cpus, vec![0, 1, 6, 7]);
        assert_eq!(topo.perf_levels[1].class, PerfClass::Performance);
        assert_eq!(topo.perf_levels[1].cpus, vec![8, 9, 10, 11]);
        assert_eq!(topo.perf_levels[2].class, PerfClass::Efficiency);
        assert_eq!(topo.perf_levels[2].cpus, vec![2, 3, 4, 5]);

        // Auto reserves CPU 0 + 4 A520s -> 7 pure performance cores fastest-level-first.
        let auto7 = plan_vcpu_pinning(&topo, 7, &PinPolicy::Auto);
        assert_eq!(auto7.guest_vcpu_cpus, vec![1, 6, 7, 8, 9, 10, 11]);
        assert_eq!(
            auto7.per_vcpu_masks,
            vec![
                vec![1],
                vec![6],
                vec![7],
                vec![8],
                vec![9],
                vec![10],
                vec![11]
            ]
        );
        assert_eq!(auto7.host_io_cpus, vec![0, 2, 3, 4, 5]);
        assert_eq!(auto7.worker_cpus, vec![0, 2, 3, 4, 5]);
        assert!(auto7.reserved_cpu0);
        assert!(!auto7.mixed_tiers);

        // Requesting 4 vCPUs in Auto takes top-ranked non-CPU0 cores first: 1,6,7 then 8.
        let auto4 = plan_vcpu_pinning(&topo, 4, &PinPolicy::Auto);
        assert_eq!(auto4.guest_vcpu_cpus, vec![1, 6, 7, 8]);
        assert_eq!(auto4.host_io_cpus, vec![0, 2, 3, 4, 5]);

        // AllPcores uses all 8 performance cores (including CPU 0) and pins host/worker to the 4 A520s.
        let all8 = plan_vcpu_pinning(&topo, 8, &PinPolicy::AllPcores);
        assert_eq!(all8.guest_vcpu_cpus, vec![0, 1, 6, 7, 8, 9, 10, 11]);
        assert_eq!(all8.host_io_cpus, vec![2, 3, 4, 5]);
        assert_eq!(all8.worker_cpus, vec![2, 3, 4, 5]);
        assert!(!all8.reserved_cpu0);
        assert!(!all8.mixed_tiers);

        // Default pool mode keeps concurrent microVMs on the 7 non-CPU0 P-cores.
        let pool = plan_vcpu_pinning_default_pool(&topo, 4);
        assert_eq!(pool.guest_vcpu_cpus, vec![1, 6, 7, 8, 9, 10, 11]);
        assert_eq!(pool.per_vcpu_masks.len(), 4);
        assert!(pool
            .per_vcpu_masks
            .iter()
            .all(|m| m.as_slice() == [1, 6, 7, 8, 9, 10, 11]));
        assert_eq!(pool.host_io_cpus, vec![0, 2, 3, 4, 5]);
    }

    #[test]
    fn four_level_prime_big_mid_little_and_dual_big_dual_little() {
        // Case A: 1x X4 (cap 1024) + 3x A720 @ 3.0G (cap 850) + 2x A720 @ 2.4G (cap 680) + 2x A520 @ 1.8G (cap 310).
        let cpus_a = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_A520), Some(310), Some(1_800_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A520), Some(310), Some(1_800_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A720), Some(680), Some(2_400_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A720), Some(680), Some(2_400_000)),
            HostCpuInfo::online_cpu(4, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(5, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(6, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(7, Some(MIDR_X4), Some(1024), Some(3_300_000)),
        ];
        let topo_a = HostCpuTopology::from_cpus(cpus_a);
        assert_eq!(topo_a.perf_levels.len(), 4);
        assert_eq!(topo_a.perf_levels[0].cpus, vec![7]);
        assert_eq!(topo_a.perf_levels[0].class, PerfClass::Performance);
        assert_eq!(topo_a.perf_levels[1].cpus, vec![4, 5, 6]);
        assert_eq!(topo_a.perf_levels[1].class, PerfClass::Performance);
        assert_eq!(topo_a.perf_levels[2].cpus, vec![2, 3]);
        assert_eq!(topo_a.perf_levels[2].class, PerfClass::Performance);
        assert_eq!(topo_a.perf_levels[3].cpus, vec![0, 1]);
        assert_eq!(topo_a.perf_levels[3].class, PerfClass::Efficiency);

        // Fastest-level-first allocation picks X4 (7), then 3x A720@3.0 (4,5,6), then 2x A720@2.4 (2,3).
        let plan_a = plan_vcpu_pinning(&topo_a, 6, &PinPolicy::Auto);
        assert_eq!(plan_a.guest_vcpu_cpus, vec![7, 4, 5, 6, 2, 3]);
        assert_eq!(plan_a.host_io_cpus, vec![0, 1]);
        assert_eq!(plan_a.worker_cpus, vec![0, 1]);
        assert!(!plan_a.mixed_tiers);

        // Case B: 2 big/prime levels + 2 slower efficiency/mid levels -> BOTH slow levels excluded!
        let cpus_b = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_X4), Some(1024), Some(3_300_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A720), Some(850), Some(3_000_000)),
            HostCpuInfo::online_cpu(4, Some(MIDR_A720), Some(560), Some(2_000_000)),
            HostCpuInfo::online_cpu(5, Some(MIDR_A720), Some(560), Some(2_000_000)),
            HostCpuInfo::online_cpu(6, Some(MIDR_A520), Some(310), Some(1_600_000)),
            HostCpuInfo::online_cpu(7, Some(MIDR_A520), Some(310), Some(1_600_000)),
        ];
        let topo_b = HostCpuTopology::from_cpus(cpus_b);
        assert_eq!(topo_b.perf_levels.len(), 4);
        assert_eq!(topo_b.perf_levels[0].class, PerfClass::Performance);
        assert_eq!(topo_b.perf_levels[1].class, PerfClass::Performance);
        assert_eq!(topo_b.perf_levels[2].class, PerfClass::Efficiency);
        assert_eq!(topo_b.perf_levels[3].class, PerfClass::Efficiency);
        assert_eq!(topo_b.performance_cpus_ranked(), vec![0, 1, 2, 3]);
        assert_eq!(topo_b.efficiency_cpus_ranked(), vec![4, 5, 6, 7]);

        // Auto reserves CPU 0 and BOTH slow levels (4..=7), keeping only [1, 2, 3].
        let auto_b = plan_vcpu_pinning(&topo_b, 4, &PinPolicy::Auto);
        assert_eq!(auto_b.guest_vcpu_cpus, vec![1, 2, 3]);
        assert_eq!(auto_b.host_io_cpus, vec![0, 4, 5, 6, 7]);
        assert!(!auto_b.mixed_tiers);

        // AllPcores uses [0, 1, 2, 3] and strictly excludes [4, 5, 6, 7] for host/worker.
        let all_b = plan_vcpu_pinning(&topo_b, 4, &PinPolicy::AllPcores);
        assert_eq!(all_b.guest_vcpu_cpus, vec![0, 1, 2, 3]);
        assert_eq!(all_b.host_io_cpus, vec![4, 5, 6, 7]);
        assert_eq!(all_b.worker_cpus, vec![4, 5, 6, 7]);
    }

    #[test]
    fn offline_cpus_and_restricted_affinity_masks_are_excluded() {
        let dir = unique_tmp_dir("offline-mask");
        let _ = fs::remove_dir_all(&dir);
        let spec: &[(usize, bool, u64, u32, u32, u32)] = &[
            (0, true, MIDR_A720, 1024, 2_600_000, 0),
            (1, false, MIDR_A720, 1024, 2_600_000, 0), // offline
            (2, true, MIDR_A520, 279, 1_800_000, 1),
            (3, true, MIDR_A520, 279, 1_800_000, 1),
            (6, true, MIDR_A720, 905, 2_400_000, 2),
            (7, true, MIDR_A720, 905, 2_400_000, 2), // excluded by affinity mask below
        ];
        for &(id, online, midr, cap, freq, cluster) in spec {
            let base = dir.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(base.join("regs/identification")).unwrap();
            fs::create_dir_all(base.join("cpufreq")).unwrap();
            fs::create_dir_all(base.join("topology")).unwrap();
            if id != 0 {
                fs::write(base.join("online"), if online { "1\n" } else { "0\n" }).unwrap();
            }
            fs::write(
                base.join("regs/identification/midr_el1"),
                format!("0x{midr:016x}\n"),
            )
            .unwrap();
            fs::write(base.join("cpu_capacity"), format!("{cap}\n")).unwrap();
            fs::write(base.join("cpufreq/cpuinfo_max_freq"), format!("{freq}\n")).unwrap();
            fs::write(base.join("topology/cluster_id"), format!("{cluster}\n")).unwrap();
            fs::write(base.join("topology/core_cpus_list"), format!("{id}\n")).unwrap();
        }

        // Simulate cgroup/taskset allowing only CPUs 0, 1, 2, 3, 6 (excluding 7).
        let topo = probe_host_cpu_topology_at(&dir, Some(&[0, 1, 2, 3, 6]));
        assert_eq!(topo.all_cpus.len(), 6);
        // CPU 1 is offline; CPU 7 is non-schedulable -> active set is {0, 2, 3, 6}.
        assert_eq!(topo.active_cpus(), vec![0, 2, 3, 6]);
        assert_eq!(topo.performance_cpus_ranked(), vec![0, 6]);
        assert_eq!(topo.efficiency_cpus_ranked(), vec![2, 3]);
        assert_eq!(topo.perf_levels[0].cluster_ids, vec![0]);

        let plan = plan_vcpu_pinning(&topo, 1, &PinPolicy::Auto);
        assert_eq!(plan.guest_vcpu_cpus, vec![6]);
        assert_eq!(plan.host_io_cpus, vec![0, 2, 3]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_capacity_and_missing_midr_fallback_classification() {
        // Case 1: Missing cpu_capacity, present MIDR + max_freq_khz.
        let no_cap = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_A720), None, Some(2_600_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A720), None, Some(2_400_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A520), None, Some(1_800_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A520), None, Some(1_800_000)),
        ];
        let topo_no_cap = HostCpuTopology::from_cpus(no_cap);
        assert!(topo_no_cap.is_heterogeneous());
        assert_eq!(topo_no_cap.performance_cpus_ranked(), vec![0, 1]);
        assert_eq!(topo_no_cap.efficiency_cpus_ranked(), vec![2, 3]);

        // Case 2: Missing both cpu_capacity and midr_el1, present max_freq_khz only (2.4G vs 1.8G = 75%).
        let freq_only = vec![
            HostCpuInfo::online_cpu(0, None, None, Some(1_800_000)),
            HostCpuInfo::online_cpu(1, None, None, Some(1_800_000)),
            HostCpuInfo::online_cpu(2, None, None, Some(2_400_000)),
            HostCpuInfo::online_cpu(3, None, None, Some(2_400_000)),
        ];
        let topo_freq = HostCpuTopology::from_cpus(freq_only);
        assert!(topo_freq.is_heterogeneous());
        assert_eq!(topo_freq.performance_cpus_ranked(), vec![2, 3]);
        assert_eq!(topo_freq.efficiency_cpus_ranked(), vec![0, 1]);

        // Case 3: Missing all metadata -> single homogeneous level.
        let minimal = vec![
            HostCpuInfo::online_cpu(0, None, None, None),
            HostCpuInfo::online_cpu(1, None, None, None),
        ];
        let topo_min = HostCpuTopology::from_cpus(minimal);
        assert!(!topo_min.is_heterogeneous());
        assert_eq!(topo_min.perf_levels.len(), 1);
        assert_eq!(topo_min.performance_cpus_ranked(), vec![0, 1]);
    }

    #[test]
    fn policy_parsing_and_explicit_mixed_tier_detection() {
        assert_eq!(PinPolicy::parse("auto").unwrap(), PinPolicy::Auto);
        assert_eq!(PinPolicy::parse("AUTO").unwrap(), PinPolicy::Auto);
        assert_eq!(PinPolicy::parse("all-pcores").unwrap(), PinPolicy::AllPcores);
        assert_eq!(PinPolicy::parse("pcores").unwrap(), PinPolicy::AllPcores);
        assert_eq!(PinPolicy::parse("none").unwrap(), PinPolicy::None);
        assert_eq!(PinPolicy::parse("off").unwrap(), PinPolicy::None);
        assert_eq!(
            PinPolicy::parse("0,1,6-8").unwrap(),
            PinPolicy::Explicit(vec![0, 1, 6, 7, 8])
        );
        assert!(PinPolicy::parse("").is_err());
        assert!(PinPolicy::parse("8-4").is_err());
        assert!(PinPolicy::parse("bogus").is_err());

        let cpus = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_A76), Some(1024), Some(2_400_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A76), Some(1024), Some(2_400_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A55), Some(446), Some(1_800_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A55), Some(446), Some(1_800_000)),
        ];
        let topo = HostCpuTopology::from_cpus(cpus);

        let mixed = plan_vcpu_pinning(&topo, 2, &PinPolicy::Explicit(vec![0, 2]));
        assert!(mixed.mixed_tiers);
        assert_eq!(mixed.per_vcpu_masks, vec![vec![0], vec![2]]);
        assert_eq!(mixed.host_io_cpus, vec![1, 3]);

        let none = plan_vcpu_pinning(&topo, 2, &PinPolicy::None);
        assert!(none.guest_vcpu_cpus.is_empty());
        assert_eq!(none.per_vcpu_masks, vec![Vec::<usize>::new(), Vec::new()]);
        assert!(!none.mixed_tiers);
    }

    #[test]
    fn format_helpers_and_summary_output() {
        assert_eq!(format_cpu_list_compact(&[]), "");
        assert_eq!(format_cpu_list_compact(&[0]), "0");
        assert_eq!(format_cpu_list_compact(&[0, 1]), "0,1");
        assert_eq!(format_cpu_list_compact(&[0, 2, 3, 4, 5]), "0,2-5");
        assert_eq!(format_cpu_order(&[1, 10, 11, 6]), "1,10,11,6");

        let cpus = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_A720), Some(1024), Some(2_600_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A720), Some(1024), Some(2_600_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A520), Some(279), Some(1_800_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A520), Some(279), Some(1_800_000)),
        ];
        let topo = HostCpuTopology::from_cpus(cpus);
        let plan = plan_vcpu_pinning(&topo, 1, &PinPolicy::Auto);
        let summary = plan.format_summary(&topo, &plan.worker_cpus, &plan.host_io_cpus);
        assert!(summary.contains("2 level(s)"));
        assert!(summary.contains("L0(P):0,1@2600MHz/cap1024/midr41:d81"));
        assert!(summary.contains("L1(E):2,3@1800MHz/cap279/midr41:d80"));
        assert!(summary.contains("policy=auto"));
        assert!(summary.contains("guest=[1]"));
        assert!(summary.contains("host_io=[0,2,3]"));
        assert!(summary.contains("worker=[0,2,3]"));
    }

    #[test]
    fn fast_io_subset_prefers_reserved_pcores_when_mixed_with_ecores() {
        let cpus = vec![
            HostCpuInfo::online_cpu(0, Some(MIDR_A720), Some(1024), Some(2_600_000)),
            HostCpuInfo::online_cpu(1, Some(MIDR_A720), Some(1024), Some(2_600_000)),
            HostCpuInfo::online_cpu(2, Some(MIDR_A520), Some(279), Some(1_800_000)),
            HostCpuInfo::online_cpu(3, Some(MIDR_A520), Some(279), Some(1_800_000)),
            HostCpuInfo::online_cpu(4, Some(MIDR_A520), Some(279), Some(1_800_000)),
            HostCpuInfo::online_cpu(5, Some(MIDR_A520), Some(279), Some(1_800_000)),
        ];
        let topo = HostCpuTopology::from_cpus(cpus);
        assert_eq!(topo.fast_io_subset(&[0, 2, 3, 4, 5]), vec![0]);
        assert_eq!(topo.fast_io_subset(&[2, 3, 4, 5]), vec![2, 3, 4, 5]);
        assert_eq!(topo.fast_io_subset(&[0]), vec![0]);
        assert_eq!(topo.fast_io_subset(&[]), Vec::<usize>::new());
    }
}
