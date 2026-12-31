use std::collections::{BTreeMap, BTreeSet};

const MAX_CPU_ID: usize = 1023;
const MAX_CPU_RANGE: usize = 1024;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    pub id: usize,
    pub midr: Option<u64>,
    pub capacity: u32,
    pub max_freq_khz: u32,
}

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

#[allow(dead_code)]
fn arm_part_tier(midr: Option<u64>) -> u32 {
    let Some(m) = midr else {
        return 0;
    };
    if ((m >> 24) & 0xff) != 0x41 {
        return 0;
    }
    match ((m >> 4) & 0xfff) as u16 {
        0xd03 | 0xd04 | 0xd05 | 0xd46 | 0xd4a | 0xd80 => 1,
        0xd07 | 0xd08 | 0xd09 | 0xd0a | 0xd0b | 0xd0c | 0xd0d | 0xd41 | 0xd42 | 0xd47 | 0xd49
        | 0xd4b | 0xd4d | 0xd81 | 0xd87 | 0xd8e => 2,
        0xd40 | 0xd44 | 0xd48 | 0xd4e | 0xd4f | 0xd82 | 0xd84 | 0xd85 => 3,
        _ => 0,
    }
}

#[allow(dead_code)]
pub fn select_best_homogeneous_cluster(cpus: &[CpuInfo]) -> Vec<usize> {
    if cpus.is_empty() {
        return Vec::new();
    }
    let mut clusters: BTreeMap<(Option<u64>, u32, u32), Vec<&CpuInfo>> = BTreeMap::new();
    for cpu in cpus {
        let key = match cpu.midr {
            Some(m) => (Some(m), 0, 0),
            None => (None, cpu.capacity, cpu.max_freq_khz),
        };
        clusters.entry(key).or_default().push(cpu);
    }
    if clusters.len() <= 1 {
        let mut ids: Vec<usize> = cpus.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        ids.dedup();
        return ids;
    }

    let mut ranked: Vec<(u32, u32, u32, usize, Vec<usize>)> = clusters
        .into_iter()
        .map(|((midr, _, _), members)| {
            let cap = members.iter().map(|c| c.capacity).max().unwrap_or(0);
            let freq = members.iter().map(|c| c.max_freq_khz).max().unwrap_or(0);
            let tier = arm_part_tier(midr);
            let mut ids: Vec<usize> = members.iter().map(|c| c.id).collect();
            ids.sort_unstable();
            ids.dedup();
            (cap, freq, tier, ids.len(), ids)
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.4.first().cmp(&b.4.first()))
    });

    ranked.into_iter().next().map(|r| r.4).unwrap_or_default()
}

/// Resolve the host CPU mask to enforce for the process and its vCPU threads.
///
/// - Explicit `pin_spec` (`--pin-cpus`) always returns the parsed CPU list.
/// - Auto mode selects the best homogeneous cluster from `allowed` and returns
///   an empty list when all allowed CPUs are already homogeneous.
#[allow(dead_code)]
pub fn resolve_process_affinity_cpus(
    pin_spec: Option<&str>,
    allowed: &[CpuInfo],
) -> Result<Vec<usize>, String> {
    if let Some(spec) = pin_spec {
        return parse_cpu_list(spec);
    }
    let selected = select_best_homogeneous_cluster(allowed);
    let mut unique_allowed: Vec<usize> = allowed.iter().map(|c| c.id).collect();
    unique_allowed.sort_unstable();
    unique_allowed.dedup();
    if selected.len() == unique_allowed.len() {
        return Ok(Vec::new());
    }
    Ok(selected)
}

/// Compute the host CPU affinity mask for each vCPU thread given the resolved
/// homogeneous cluster (or explicit `--pin-cpus`) CPU list.
///
/// Every vCPU thread receives the full resolved cluster mask instead of hard-locking
/// `vcpu[i]` to `pin_cpus[i % len]`. On heterogeneous ARM64 hosts, this keeps every
/// vCPU strictly inside the homogeneous `MIDR_EL1` cluster while allowing the host
/// scheduler to balance concurrent VMs across all cores in that cluster.
#[allow(dead_code)]
pub fn vcpu_affinity_cpus(pin_cpus: &[usize]) -> Vec<usize> {
    pin_cpus.to_vec()
}

/// Computes the host CPU affinity mask for vCPU `cpu_idx`.
///
/// When `explicit_pin` is true and the operator supplied at least as many CPUs as
/// `num_vcpus`, each vCPU is pinned 1:1 to `pin_cpus[cpu_idx]` for deterministic cache
/// locality and zero vCPU migration. Otherwise, returns the full resolved cluster mask
/// so concurrent VMs share the homogeneous cluster without colliding on core 0.
#[allow(dead_code)]
pub fn vcpu_pin_for_index(
    pin_cpus: &[usize],
    cpu_idx: usize,
    num_vcpus: usize,
    explicit_pin: bool,
) -> Vec<usize> {
    if explicit_pin && num_vcpus > 0 && pin_cpus.len() >= num_vcpus && cpu_idx < pin_cpus.len() {
        return vec![pin_cpus[cpu_idx]];
    }
    vcpu_affinity_cpus(pin_cpus)
}

/// Computes spare host CPUs suitable for background I/O threads (such as web display
/// encoding/streaming) by taking `allowed` CPUs disjoint from both `vcpu_cpus` and `gpu_cpus`.
/// Returns an empty list when no disjoint spare cores remain.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub fn host_io_affinity_cpus(
    allowed: &[usize],
    vcpu_cpus: &[usize],
    gpu_cpus: &[usize],
) -> Vec<usize> {
    if vcpu_cpus.is_empty() && gpu_cpus.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<usize> = allowed
        .iter()
        .copied()
        .filter(|cpu| !vcpu_cpus.contains(cpu) && !gpu_cpus.contains(cpu))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(target_os = "linux")]
pub fn build_cpu_set(cpus: &[usize]) -> Option<libc::cpu_set_t> {
    if cpus.is_empty() {
        return None;
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let mut any = false;
        for &cpu in cpus {
            if cpu < libc::CPU_SETSIZE as usize {
                libc::CPU_SET(cpu, &mut set);
                any = true;
            }
        }
        if any {
            Some(set)
        } else {
            None
        }
    }
}

#[cfg(target_os = "linux")]
pub fn pin_current_thread(cpus: &[usize]) -> Result<(), String> {
    let Some(set) = build_cpu_set(cpus) else {
        return Ok(());
    };
    unsafe {
        let rc = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("sched_setaffinity failed: {err}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn read_allowed_cpus() -> Vec<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for cpu in 0..(libc::CPU_SETSIZE as usize).min(MAX_CPU_ID + 1) {
            if libc::CPU_ISSET(cpu, &set) {
                out.push(cpu);
            }
        }
        out
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn read_sysfs_u64(path: &str) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn resolve_and_pin_process(pin_spec: Option<&str>) -> Result<Vec<usize>, String> {
    let cpus = if pin_spec.is_some() {
        resolve_process_affinity_cpus(pin_spec, &[])?
    } else {
        let allowed = read_allowed_cpus();
        let infos: Vec<CpuInfo> = allowed
            .iter()
            .map(|&id| {
                let base = format!("/sys/devices/system/cpu/cpu{id}");
                let midr = read_sysfs_u64(&format!("{base}/regs/identification/midr_el1"));
                let capacity = read_sysfs_u64(&format!("{base}/cpu_capacity")).unwrap_or(0) as u32;
                let max_freq_khz =
                    read_sysfs_u64(&format!("{base}/cpufreq/cpuinfo_max_freq")).unwrap_or(0) as u32;
                CpuInfo {
                    id,
                    midr,
                    capacity,
                    max_freq_khz,
                }
            })
            .collect();
        resolve_process_affinity_cpus(None, &infos)?
    };
    if !cpus.is_empty() {
        pin_current_thread(&cpus)?;
    }
    Ok(cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ranges_and_dedup() {
        assert_eq!(parse_cpu_list("4-7").unwrap(), vec![4, 5, 6, 7]);
        assert_eq!(parse_cpu_list("7,4-6,5").unwrap(), vec![4, 5, 6, 7]);
        assert!(parse_cpu_list("").is_err());
        assert!(parse_cpu_list("7-4").is_err());
        assert!(parse_cpu_list("abc").is_err());
    }

    #[test]
    fn rk3588_selects_cortex_a76_cluster() {
        let mut cpus = Vec::new();
        for id in 0..4 {
            cpus.push(CpuInfo {
                id,
                midr: Some(0x412f_d050),
                capacity: 446,
                max_freq_khz: 1_800_000,
            });
        }
        for id in 4..8 {
            cpus.push(CpuInfo {
                id,
                midr: Some(0x414f_d0b0),
                capacity: 1024,
                max_freq_khz: 2_400_000,
            });
        }
        assert_eq!(select_best_homogeneous_cluster(&cpus), vec![4, 5, 6, 7]);

        let no_midr: Vec<CpuInfo> = cpus
            .into_iter()
            .map(|mut c| {
                c.midr = None;
                c
            })
            .collect();
        assert_eq!(select_best_homogeneous_cluster(&no_midr), vec![4, 5, 6, 7]);
    }

    #[test]
    fn heterogeneous_eight_big_cluster_uses_full_cluster_mask_for_vcpus() {
        // 8x Cortex-A720 (shared MIDR across 4 frequency domains, CPUs 0,1,6..11)
        // + 4x Cortex-A520 (CPUs 2..5).
        let a720_midr = Some(0x410f_d810);
        let a520_midr = Some(0x410f_d800);
        let mut cpus = Vec::new();
        for (id, freq) in [
            (0, 2_600_000),
            (1, 2_600_000),
            (6, 2_500_000),
            (7, 2_500_000),
            (8, 2_400_000),
            (9, 2_400_000),
            (10, 2_200_000),
            (11, 2_200_000),
        ] {
            cpus.push(CpuInfo {
                id,
                midr: a720_midr,
                capacity: 1024,
                max_freq_khz: freq,
            });
        }
        for id in 2..=5 {
            cpus.push(CpuInfo {
                id,
                midr: a520_midr,
                capacity: 400,
                max_freq_khz: 1_800_000,
            });
        }

        let resolved = resolve_process_affinity_cpus(None, &cpus).unwrap();
        assert_eq!(resolved, vec![0, 1, 6, 7, 8, 9, 10, 11]);
        // Every vCPU receives the full 8-core homogeneous cluster mask so concurrent
        // 4-vCPU VMs can schedule across CPUs 8..11 instead of colliding on 0,1,6,7,
        // while still staying strictly off the Cortex-A520 little cores 2..5.
        let mask = vcpu_affinity_cpus(&resolved);
        assert_eq!(mask, vec![0, 1, 6, 7, 8, 9, 10, 11]);
        assert!(mask.iter().all(|id| !(2..=5).contains(id)));

        // Already-homogeneous allowed sets (e.g. homogeneous host or taskset on little cores)
        // return an empty mask so no extra affinity narrowing is applied.
        let little_only: Vec<CpuInfo> = cpus.iter().filter(|c| c.midr == a520_midr).cloned().collect();
        assert_eq!(resolve_process_affinity_cpus(None, &little_only).unwrap(), Vec::<usize>::new());
        assert_eq!(vcpu_affinity_cpus(&[]), Vec::<usize>::new());

        // Explicit --pin-cpus masks (both subset and single-CPU) are preserved verbatim.
        let explicit_subset = resolve_process_affinity_cpus(Some("8-11"), &cpus).unwrap();
        assert_eq!(vcpu_affinity_cpus(&explicit_subset), vec![8, 9, 10, 11]);
        let explicit_single = resolve_process_affinity_cpus(Some("6"), &cpus).unwrap();
        assert_eq!(vcpu_affinity_cpus(&explicit_single), vec![6]);
    }

    #[test]
    fn host_io_affinity_excludes_vcpu_and_gpu_cores() {
        let all: Vec<usize> = (0..12).collect();
        let vcpus = vec![0, 1, 6, 7, 10, 11];
        let gpu = vec![8, 9];
        assert_eq!(
            host_io_affinity_cpus(&all, &vcpus, &gpu),
            vec![2, 3, 4, 5]
        );
        assert_eq!(host_io_affinity_cpus(&all, &[], &[]), Vec::<usize>::new());
        assert_eq!(
            host_io_affinity_cpus(&[0, 1, 8, 9], &[0, 1], &[8, 9]),
            Vec::<usize>::new()
        );
        assert_eq!(vcpu_pin_for_index(&vcpus, 0, 6, true), vec![0]);
        assert_eq!(vcpu_pin_for_index(&vcpus, 5, 6, true), vec![11]);
        assert_eq!(vcpu_pin_for_index(&vcpus, 0, 6, false), vcpus);
        assert_eq!(vcpu_pin_for_index(&[0, 1], 0, 4, true), vec![0, 1]);
    }
}
