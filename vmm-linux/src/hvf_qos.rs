#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::ffi::CString;
use std::sync::OnceLock;

// Darwin priority constants from <sys/resource.h>.
// Note: getpriority(PRIO_DARWIN_{THREAD,PROCESS}, 0) returns 1 when PRIO_DARWIN_BG
// is active and 0 otherwise (not PRIO_DARWIN_BG = 0x1000).
const PRIO_DARWIN_THREAD: libc::c_int = 3;
const PRIO_DARWIN_PROCESS: libc::c_int = 4;

// Darwin QoS class constants from <sys/qos.h>.
pub const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
pub const QOS_CLASS_USER_INITIATED: u32 = 0x19;
pub const QOS_CLASS_DEFAULT: u32 = 0x15;
pub const QOS_CLASS_UTILITY: u32 = 0x11;
pub const QOS_CLASS_BACKGROUND: u32 = 0x09;
pub const QOS_CLASS_UNSPECIFIED: u32 = 0x00;

const RELPRIO_PRIMARY: i32 = 0;
const RELPRIO_IO_FAST: i32 = -4;
const RELPRIO_SECONDARY: i32 = -8;
const MAX_PERF_LEVELS: u32 = 8;

const ENV_QOS_OVERRIDE: &str = "KIDO_HVF_QOS";

extern "C" {
    fn pthread_set_qos_class_self_np(
        qos_class: u32,
        relative_priority: libc::c_int,
    ) -> libc::c_int;
    #[cfg(test)]
    fn pthread_get_qos_class_np(
        pthread: libc::pthread_t,
        qos_class: *mut u32,
        relative_priority: *mut libc::c_int,
    ) -> libc::c_int;
}

/// Host Apple Silicon performance-level CPU topology discovered via sysctl.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerfTopology {
    pub total_cpus: u32,
    pub n_levels: u32,
    pub n_super: u32,
    pub n_perf: u32,
    pub n_eff: u32,
}

/// Selected pthread QoS class and relative priority for a vCPU thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QosSelection {
    pub qos_class: u32,
    pub relative_priority: i32,
    pub cluster: &'static str,
}

/// Scheduling role for non-vCPU VMM threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QosRole {
    /// Process startup, slot claim, and snapshot restore hot path.
    PrimaryCompute,
    /// Latency-sensitive VirtIO worker threads (virtio-net, virtio-fs).
    IoFast,
    /// Auxiliary control, signal, and watchdog threads kept off fast cores.
    AuxUtility,
}

static HOST_TOPOLOGY: OnceLock<PerfTopology> = OnceLock::new();

fn sysctl_u32(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut val32: u32 = 0;
    let mut sz = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val32 as *mut u32).cast::<libc::c_void>(),
            &mut sz,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && sz == std::mem::size_of::<u32>() {
        return Some(val32);
    }
    let mut val64: u64 = 0;
    let mut sz64 = std::mem::size_of::<u64>();
    let rc64 = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut val64 as *mut u64).cast::<libc::c_void>(),
            &mut sz64,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc64 == 0 && sz64 == std::mem::size_of::<u64>() {
        return u32::try_from(val64).ok();
    }
    None
}

fn sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut buf = [0u8; 64];
    let mut sz = buf.len() - 1;
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut sz,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let used = sz.min(buf.len() - 1);
    let nul_pos = buf[..used].iter().position(|&b| b == 0).unwrap_or(used);
    Some(String::from_utf8_lossy(&buf[..nul_pos]).into_owned())
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn classify_perf_levels(total_cpus: u32, levels: &[(Option<&str>, u32)]) -> PerfTopology {
    let total = total_cpus.max(1);
    let mut topo = PerfTopology {
        total_cpus: total,
        n_levels: levels.len() as u32,
        n_super: 0,
        n_perf: 0,
        n_eff: 0,
    };
    for (idx, &(name_opt, count)) in levels.iter().enumerate() {
        if count == 0 {
            continue;
        }
        let name = name_opt.unwrap_or("");
        if starts_with_ascii_ci(name, "Super") {
            topo.n_super = topo.n_super.saturating_add(count);
        } else if starts_with_ascii_ci(name, "Performance") {
            topo.n_perf = topo.n_perf.saturating_add(count);
        } else if starts_with_ascii_ci(name, "Efficiency") {
            topo.n_eff = topo.n_eff.saturating_add(count);
        } else if idx == 0 {
            topo.n_perf = topo.n_perf.saturating_add(count);
        } else {
            topo.n_eff = topo.n_eff.saturating_add(count);
        }
    }
    if topo.n_super + topo.n_perf + topo.n_eff == 0 {
        topo.n_perf = total;
        topo.n_levels = 1;
    }
    topo
}

fn probe_host_topology() -> PerfTopology {
    let total_cpus = sysctl_u32("hw.ncpu").unwrap_or(1).max(1);
    let n_levels = sysctl_u32("hw.nperflevels").unwrap_or(0);
    if n_levels == 0 || n_levels > MAX_PERF_LEVELS {
        return classify_perf_levels(total_cpus, &[]);
    }
    let mut owned: Vec<(Option<String>, u32)> = Vec::with_capacity(n_levels as usize);
    for i in 0..n_levels {
        let name = sysctl_string(&format!("hw.perflevel{i}.name"));
        let phys = sysctl_u32(&format!("hw.perflevel{i}.physicalcpu")).unwrap_or(0);
        let cnt = if phys > 0 {
            phys
        } else {
            sysctl_u32(&format!("hw.perflevel{i}.logicalcpu")).unwrap_or(0)
        };
        owned.push((name, cnt));
    }
    let refs: Vec<(Option<&str>, u32)> = owned.iter().map(|(n, c)| (n.as_deref(), *c)).collect();
    classify_perf_levels(total_cpus, &refs)
}

fn env_disables_qos(env_override: Option<&str>) -> bool {
    matches!(env_override, Some("off") | Some("inherit"))
}

/// Clears inherited `PRIO_DARWIN_BG` clamps on the current process and thread so
/// VMM processes spawned by background daemons or launch agents are not throttled
/// onto Efficiency cores or background I/O queues.
pub fn clear_darwin_bg_clamp() {
    unsafe {
        if libc::getpriority(PRIO_DARWIN_PROCESS, 0) > 0 {
            let _ = libc::setpriority(PRIO_DARWIN_PROCESS, 0, 0);
        }
        if libc::getpriority(PRIO_DARWIN_THREAD, 0) > 0 {
            let _ = libc::setpriority(PRIO_DARWIN_THREAD, 0, 0);
        }
    }
}

fn clear_thread_bg_clamp() {
    unsafe {
        if libc::getpriority(PRIO_DARWIN_THREAD, 0) > 0 {
            let _ = libc::setpriority(PRIO_DARWIN_THREAD, 0, 0);
        }
    }
}

/// Initializes host performance-level topology cache and clears any inherited
/// `PRIO_DARWIN_BG` clamp on the process and calling thread.
pub fn init_process() {
    let env_val = std::env::var(ENV_QOS_OVERRIDE).ok();
    if !env_disables_qos(env_val.as_deref()) {
        clear_darwin_bg_clamp();
    }
    let _ = HOST_TOPOLOGY.get_or_init(probe_host_topology);
}

/// Returns the cached host Apple Silicon performance-level topology.
pub fn host_topology() -> PerfTopology {
    *HOST_TOPOLOGY.get_or_init(probe_host_topology)
}

/// Pure scheduling policy mapping `(topology, env_override, cpu_id)` to a Darwin QoS
/// class and relative priority. Returns `None` when scheduling is explicitly left
/// inherited (`off`, `inherit`, or an unrecognized override value).
pub fn select_vcpu_qos(
    topo: PerfTopology,
    env_override: Option<&str>,
    cpu_id: u32,
) -> Option<QosSelection> {
    if let Some(raw) = env_override.filter(|s| !s.is_empty()) {
        match raw {
            "off" | "inherit" => return None,
            "background" => {
                return Some(QosSelection {
                    qos_class: QOS_CLASS_BACKGROUND,
                    relative_priority: 0,
                    cluster: "bg",
                });
            }
            "utility" => {
                return Some(QosSelection {
                    qos_class: QOS_CLASS_UTILITY,
                    relative_priority: 0,
                    cluster: "util",
                });
            }
            "default" => {
                return Some(QosSelection {
                    qos_class: QOS_CLASS_DEFAULT,
                    relative_priority: 0,
                    cluster: "def",
                });
            }
            "user_initiated" => {
                return Some(QosSelection {
                    qos_class: QOS_CLASS_USER_INITIATED,
                    relative_priority: 0,
                    cluster: "ui",
                });
            }
            "user_interactive" => {
                return Some(QosSelection {
                    qos_class: QOS_CLASS_USER_INTERACTIVE,
                    relative_priority: 0,
                    cluster: "ux",
                });
            }
            "auto" => {}
            _ => return None,
        }
    }

    let n_super = topo.n_super;
    let n_perf = topo.n_perf;
    let n_big = n_super.saturating_add(n_perf);

    if n_super > 0 {
        if cpu_id < n_super {
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: RELPRIO_PRIMARY,
                cluster: "S",
            })
        } else if cpu_id < n_big {
            // Yield Super cores to lower-indexed vCPUs under saturation while still
            // allowing promotion onto an idle Super core for single-thread bursts.
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: RELPRIO_SECONDARY,
                cluster: "P",
            })
        } else {
            // Spillover vCPUs beyond Super+Performance budget burst onto idle fast
            // cores and spill onto Efficiency cores when all fast cores are busy.
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INITIATED,
                relative_priority: RELPRIO_SECONDARY,
                cluster: "E-spill",
            })
        }
    } else if n_perf > 0 {
        if cpu_id < n_perf {
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: RELPRIO_PRIMARY,
                cluster: "P",
            })
        } else {
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INITIATED,
                relative_priority: RELPRIO_SECONDARY,
                cluster: "E-spill",
            })
        }
    } else {
        Some(QosSelection {
            qos_class: QOS_CLASS_USER_INTERACTIVE,
            relative_priority: RELPRIO_PRIMARY,
            cluster: "P",
        })
    }
}

/// Applies topology-aware QoS scheduling to the calling vCPU thread.
pub fn apply_vcpu(cpu_id: u32) {
    let env_val = std::env::var(ENV_QOS_OVERRIDE).ok();
    if env_disables_qos(env_val.as_deref()) {
        return;
    }
    clear_thread_bg_clamp();
    let topo = host_topology();
    if let Some(sel) = select_vcpu_qos(topo, env_val.as_deref(), cpu_id) {
        unsafe {
            let _ = pthread_set_qos_class_self_np(sel.qos_class, sel.relative_priority);
        }
    }
}

/// Applies role-appropriate QoS scheduling to a non-vCPU VMM thread.
pub fn apply_role(role: QosRole) {
    let env_val = std::env::var(ENV_QOS_OVERRIDE).ok();
    if env_disables_qos(env_val.as_deref()) {
        return;
    }
    clear_thread_bg_clamp();
    let (qos_class, relprio) = match role {
        QosRole::PrimaryCompute => (QOS_CLASS_USER_INTERACTIVE, RELPRIO_PRIMARY),
        QosRole::IoFast => (QOS_CLASS_USER_INTERACTIVE, RELPRIO_IO_FAST),
        QosRole::AuxUtility => (QOS_CLASS_UTILITY, 0),
    };
    unsafe {
        let _ = pthread_set_qos_class_self_np(qos_class, relprio);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_qos_three_level_super_perf_eff_topology() {
        let topo = PerfTopology {
            total_cpus: 12,
            n_levels: 3,
            n_super: 2,
            n_perf: 4,
            n_eff: 6,
        };
        assert_eq!(
            select_vcpu_qos(topo, None, 0),
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: 0,
                cluster: "S",
            })
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 1),
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: 0,
                cluster: "S",
            })
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 2),
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: -8,
                cluster: "P",
            })
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 5),
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INTERACTIVE,
                relative_priority: -8,
                cluster: "P",
            })
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 6),
            Some(QosSelection {
                qos_class: QOS_CLASS_USER_INITIATED,
                relative_priority: -8,
                cluster: "E-spill",
            })
        );
    }

    #[test]
    fn select_qos_two_level_super_perf_topology() {
        let topo = PerfTopology {
            total_cpus: 18,
            n_levels: 2,
            n_super: 6,
            n_perf: 12,
            n_eff: 0,
        };
        assert_eq!(
            select_vcpu_qos(topo, None, 0).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, 0, "S"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 5).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, 0, "S"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 6).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, -8, "P"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 17).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, -8, "P"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 18).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INITIATED, -8, "E-spill"))
        );
    }

    #[test]
    fn select_qos_two_level_perf_eff_topology() {
        let topo = PerfTopology {
            total_cpus: 10,
            n_levels: 2,
            n_super: 0,
            n_perf: 4,
            n_eff: 6,
        };
        assert_eq!(
            select_vcpu_qos(topo, None, 0).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, 0, "P"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 3).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INTERACTIVE, 0, "P"))
        );
        assert_eq!(
            select_vcpu_qos(topo, None, 4).map(|s| (s.qos_class, s.relative_priority, s.cluster)),
            Some((QOS_CLASS_USER_INITIATED, -8, "E-spill"))
        );
    }

    #[test]
    fn select_qos_env_overrides_and_unknown_values() {
        let topo = PerfTopology {
            total_cpus: 8,
            n_levels: 2,
            n_super: 0,
            n_perf: 4,
            n_eff: 4,
        };
        assert_eq!(select_vcpu_qos(topo, Some("off"), 0), None);
        assert_eq!(select_vcpu_qos(topo, Some("inherit"), 0), None);
        assert_eq!(select_vcpu_qos(topo, Some("bogus"), 0), None);
        assert_eq!(
            select_vcpu_qos(topo, Some("auto"), 0).map(|s| (s.qos_class, s.relative_priority)),
            Some((QOS_CLASS_USER_INTERACTIVE, 0))
        );
        assert_eq!(
            select_vcpu_qos(topo, Some("utility"), 0).map(|s| (s.qos_class, s.relative_priority)),
            Some((QOS_CLASS_UTILITY, 0))
        );
        assert_eq!(
            select_vcpu_qos(topo, Some("background"), 0)
                .map(|s| (s.qos_class, s.relative_priority)),
            Some((QOS_CLASS_BACKGROUND, 0))
        );
        assert_eq!(
            select_vcpu_qos(topo, Some("user_initiated"), 0)
                .map(|s| (s.qos_class, s.relative_priority)),
            Some((QOS_CLASS_USER_INITIATED, 0))
        );
    }

    #[test]
    fn classify_perf_levels_handles_case_and_empty_fallback() {
        let parsed = classify_perf_levels(
            12,
            &[(Some("super"), 2), (Some("PERFORMANCE"), 4), (Some("Efficiency"), 6)],
        );
        assert_eq!(parsed.n_super, 2);
        assert_eq!(parsed.n_perf, 4);
        assert_eq!(parsed.n_eff, 6);

        let fallback = classify_perf_levels(8, &[]);
        assert_eq!(fallback.n_levels, 1);
        assert_eq!(fallback.n_perf, 8);
        assert_eq!(fallback.n_super, 0);
        assert_eq!(fallback.n_eff, 0);
    }

    #[test]
    fn host_topology_and_thread_qos_application_succeed() {
        let topo = host_topology();
        assert!(topo.total_cpus >= 1);
        assert!(topo.n_super + topo.n_perf + topo.n_eff >= 1);

        // Verify PRIO_DARWIN_THREAD background clamp is detected (> 0) and cleared to 0.
        let bg_handle = std::thread::spawn(|| {
            unsafe {
                assert_eq!(libc::setpriority(PRIO_DARWIN_THREAD, 0, 0x1000), 0);
                assert_eq!(libc::getpriority(PRIO_DARWIN_THREAD, 0), 1);
            }
            clear_thread_bg_clamp();
            unsafe {
                assert_eq!(libc::getpriority(PRIO_DARWIN_THREAD, 0), 0);
            }
        });
        bg_handle.join().unwrap();

        // Verify QoS role and vCPU scheduling classes apply cleanly on a normal thread.
        let qos_handle = std::thread::spawn(|| {
            apply_role(QosRole::IoFast);
            let mut qc: u32 = QOS_CLASS_UNSPECIFIED;
            let mut rel: libc::c_int = 0;
            unsafe {
                assert_eq!(
                    pthread_get_qos_class_np(libc::pthread_self(), &mut qc, &mut rel),
                    0
                );
            }
            assert_eq!(qc, QOS_CLASS_USER_INTERACTIVE);
            assert_eq!(rel, RELPRIO_IO_FAST);

            apply_role(QosRole::AuxUtility);
            unsafe {
                assert_eq!(
                    pthread_get_qos_class_np(libc::pthread_self(), &mut qc, &mut rel),
                    0
                );
            }
            assert_eq!(qc, QOS_CLASS_UTILITY);
            assert_eq!(rel, 0);

            apply_vcpu(0);
            unsafe {
                assert_eq!(
                    pthread_get_qos_class_np(libc::pthread_self(), &mut qc, &mut rel),
                    0
                );
            }
            assert_eq!(qc, QOS_CLASS_USER_INTERACTIVE);
            assert_eq!(rel, RELPRIO_PRIMARY);
        });
        qos_handle.join().unwrap();
    }
}
