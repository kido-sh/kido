#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
#![cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]

mod affinity;
#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
mod arm64_decode;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod boot;
mod hardening;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf_qos;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf_sys;
mod irq;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod kvm;
mod memory;
mod metrics;
mod migration;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod mmio;
mod net;
mod notify;
mod pci;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod pl011;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod pl031;
mod raid1;
mod seccomp;
mod slot;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod snapshot;
mod virtio;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
mod web_display;
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
mod x86_64;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::memory::{default_slot_max_ram_mib, probe_max_ram_bytes, MIN_RAM_SIZE};
use crate::net::{parse_forward, parse_mac, ForwardSpec, DEFAULT_GUEST_MAC};
use crate::notify::validate_notify_fd;
use crate::pl011::DEFAULT_CONSOLE_MAX_BYTES;
use crate::snapshot::MAX_SNAP_VCPUS;
use crate::virtio::blk::DiskSyncMode;
use crate::virtio::cow::{
    parse_byte_size, DiskMode, IsolationProfile, DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET,
    MAX_COW_CHAIN_DEPTH,
};
use crate::virtio::cow3::{Cow3ConfigPatch, Cow3Profile};
use crate::virtio::fs::{parse_share_spec, ShareConfig};
use crate::virtio::input::evdev::EvdevSpec;
use crate::virtio::metal::{
    parse_gpu_bar_size, parse_metal_api_level, GpuFamily, GpuMode, GpuProfile, HotplugPolicy,
    DEFAULT_LINUX_GPU_MIB, DEFAULT_MAX_GPU_SLOTS, MAX_GPU_MIB, MIN_GPU_MIB,
};
use crate::virtio::npu::{DEFAULT_NPU_SHM_MIB, MAX_NPU_SHM_MIB, MIN_NPU_SHM_MIB};

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_KBD: u8 = 26;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_TABLET: u8 = 27;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_MOUSE: u8 = 28;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_NPU: u8 = 29;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
const KVM_SLOT_VIRTIO_NPU: u32 = 128;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_VSOCK: u8 = 30;
pub(crate) const PCI_SLOT_VIRTIO_RNG: u8 = 31;

/// Probes the host hardware maximum vCPU count via Hypervisor.framework / KVM,
/// bounded by the parser sanity guard `MAX_SNAP_VCPUS`.
pub(crate) fn probe_max_vcpus() -> usize {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let hw = crate::hvf::max_vcpus();
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let hw = crate::kvm::max_vcpus();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let hw = crate::x86_64::kvm::max_vcpus();
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    )))]
    let hw = MAX_SNAP_VCPUS;
    hw.clamp(1, MAX_SNAP_VCPUS)
}

/// Returns the stricter of the pre-warmed slot and incoming claim isolation profiles.
#[cfg_attr(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)), allow(dead_code))]
pub(crate) fn effective_isolation(
    slot_iso: IsolationProfile,
    claim_iso: IsolationProfile,
) -> IsolationProfile {
    slot_iso.max(claim_iso)
}

/// Parses `SNAPSHOT <dir>` or `SNAPSHOT <dir>\t<parent_ram>` control payloads.
pub(crate) fn parse_snapshot_cmd(arg: &str) -> Result<(&str, Option<&Path>), String> {
    if let Some((dir, rest)) = arg.split_once('\t') {
        if dir.is_empty() || rest.is_empty() || rest.contains('\t') {
            return Err("invalid SNAPSHOT command arguments".to_string());
        }
        Ok((dir, Some(Path::new(rest))))
    } else {
        Ok((arg, None))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DiskSpec {
    pub(crate) path: PathBuf,
    pub(crate) read_only: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CliConfig {
    pub(crate) kernel: Option<PathBuf>,
    pub(crate) initrd: Option<PathBuf>,
    pub(crate) restore: Option<PathBuf>,
    pub(crate) slot_wait_fd: Option<RawFd>,
    pub(crate) max_ram_mib: usize,
    pub(crate) ready_fd: Option<RawFd>,
    pub(crate) control_sock: Option<PathBuf>,
    pub(crate) control_fd: Option<RawFd>,
    pub(crate) control_peer_pid: Option<u32>,
    pub(crate) root_disk: Option<PathBuf>,
    pub(crate) root_disk_base: Option<PathBuf>,
    pub(crate) disk_layers: Vec<PathBuf>,
    pub(crate) cow_store: Option<PathBuf>,
    pub(crate) disk_mode: DiskMode,
    pub(crate) disk_ram_budget: u64,
    pub(crate) disk_ram_budget_explicit: bool,
    pub(crate) disk_quota: u64,
    pub(crate) disk_quota_explicit: bool,
    pub(crate) disk_cow3_patch: Option<Cow3ConfigPatch>,
    pub(crate) disk_cow3_arena: Option<PathBuf>,
    pub(crate) disk_cow3_snap: u64,
    pub(crate) disk_cow3_tip_file: Option<PathBuf>,
    pub(crate) disk_key_file: Option<PathBuf>,
    pub(crate) auto_remove: bool,
    pub(crate) extra_disks: Vec<DiskSpec>,
    pub(crate) shares: Vec<ShareConfig>,
    pub(crate) notify_fd: Option<RawFd>,
    pub(crate) watch_paths: Vec<PathBuf>,
    pub(crate) memory_mib: usize,
    pub(crate) cpus: usize,
    pub(crate) boot_args: String,
    pub(crate) cmdline_file: Option<PathBuf>,
    pub(crate) console_log: Option<PathBuf>,
    pub(crate) console_max: u64,
    pub(crate) pin_cpus: Option<String>,
    pub(crate) state_file: Option<PathBuf>,
    pub(crate) disk_sync: DiskSyncMode,
    pub(crate) disk_sync_explicit: bool,
    pub(crate) mac: [u8; 6],
    pub(crate) mac_explicit: bool,
    pub(crate) forwards: Vec<ForwardSpec>,
    pub(crate) restrict: bool,
    pub(crate) net_egress: Option<String>,
    pub(crate) blocked_host_ipv4: Vec<std::net::Ipv4Addr>,
    pub(crate) no_host_net: bool,
    pub(crate) hugepages: bool,
    pub(crate) isolation: IsolationProfile,
    pub(crate) core_sched_share_pid: Option<u32>,
    pub(crate) vsock_cid: Option<u64>,
    pub(crate) landlock_rw: Vec<PathBuf>,
    pub(crate) landlock_ro: Vec<PathBuf>,
    pub(crate) gpu: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_memory_mib: usize,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_memory_explicit: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_bar_size: Option<u64>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_max_slots: u32,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_drain_timeout: Option<Duration>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_worker: Option<(&'static str, PathBuf)>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_trace: Option<PathBuf>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_profile: GpuProfile,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) web_display: Option<std::net::SocketAddr>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) web_display_token: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) web_display_size: (u32, u32),
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) kms_display: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) input_evdev: Vec<EvdevSpec>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) input_evdev_grab: bool,
    pub(crate) npu: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) npu_memory_mib: usize,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) npu_worker: Option<PathBuf>,
}

/// Derives the default Linux GPU shared memory size in MiB proportionally from
/// guest RAM, optional probed host RAM, and BAR4 aperture (no artificial 1 GiB cap).
fn default_linux_gpu_mib_for(
    memory_mib: usize,
    host_ram_mib: Option<usize>,
    bar4_bytes: Option<u64>,
) -> usize {
    let mut mib = (memory_mib / 2).max(DEFAULT_LINUX_GPU_MIB);
    if let Some(host_mib) = host_ram_mib.filter(|&h| h > 0) {
        let host_cap = (host_mib.saturating_mul(3) / 4).max(MIN_GPU_MIB);
        mib = mib.min(host_cap);
    }
    if let Some(bar_bytes) = bar4_bytes.filter(|&b| b > 0) {
        let bar_mib = usize::try_from(bar_bytes >> 20).unwrap_or(MAX_GPU_MIB);
        if bar_mib >= MIN_GPU_MIB {
            mib = mib.min(bar_mib);
        }
    }
    mib.clamp(MIN_GPU_MIB, MAX_GPU_MIB)
}

fn default_linux_gpu_mib(memory_mib: usize, bar4_bytes: Option<u64>) -> usize {
    default_linux_gpu_mib_for(memory_mib, None, bar4_bytes)
}

fn usage() -> ! {
    eprintln!(
        "usage: kido-vmm (--kernel PATH [--initrd PATH] | --restore SNAPSHOT_DIR | --slot-wait FD | cow3 <subcommand>) \
         [--disk PATH [--disk-base PATH] [--disk-layer PATH ...] [--cow-store DIR]] \
         [--disk-cow3-arena DIR [--disk-cow3-snap N] [--disk-cow3-tip-file PATH] [--disk-key-file PATH]] \
         [--disk-mode auto|ephemeral|persistent] [--disk-preset|--disk-profile balanced|large-blob|ephemeral] \
         [--disk-conf PATH] [--disk-opt KEY=VAL ...] [--disk-ram-budget SIZE] [--disk-quota SIZE] [--rm] \
         [--extra-disk PATH] [--extra-disk-ro PATH] \
         [--share NAME=DIR] [--share-ro NAME=DIR] [--notify-fd N --watch DIR ...] \
         [--memory MIB] [--max-ram-mib MIB] [--cpus N] [--boot-args STR | --cmdline-file PATH] \
         [--console-log PATH | --console PATH] [--console-max BYTES] [--pin-cpus LIST] \
         [--state-file PATH] [--control-sock PATH [--control-peer-pid PID] | --control-fd N] [--ready-fd N] [--disk-sync full|none] \
         [--mac AA:BB:CC:DD:EE:FF] [--forward tcp|udp:HOST_IP:HOST_PORT:[GUEST_IP:]GUEST_PORT | unix:HOST_SOCK:[GUEST_IP:]GUEST_PORT] \
         [--restrict] [--net-egress SPEC] [--block-host-ipv4 IPV4 ...] [--no-host-net] [--hugepages] [--isolation standard|tenant|strict] [--core-sched-share-pid PID] \
         [--vsock-cid CID] \
         [--gpu] [--gpu-memory MIB] [--gpu-bar-size SIZE] [--gpu-max-slots N] \
         [--gpu-drain-timeout MS] [--gpu-worker PATH] [--gpu-trace PATH] \
         [--gpu-mode auto|compute|graphics] [--gpu-min-metal 2|3|4] [--gpu-max-metal 2|3|4] \
         [--gpu-min-family FAMILY] [--gpu-max-family FAMILY] \
         [--web-display HOST:PORT] [--web-display-token TOKEN|auto] [--web-display-size WxH] \
         [--kms-display auto|CARD[:CONNECTOR[:WxH[@HZ]]]] \
         [--input-evdev PATH|auto ...] [--input-evdev-grab] \
         [--npu] [--npu-memory MIB] [--npu-worker PATH] [--version]"
    );
    std::process::exit(2);
}

fn validate_passed_fd(fd: RawFd, flag: &str) -> Result<RawFd, String> {
    if fd < 3 {
        return Err(format!("invalid {flag} '{fd}' (must be >= 3)"));
    }
    Ok(fd)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliConfig, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut kernel: Option<PathBuf> = None;
    let mut initrd: Option<PathBuf> = None;
    let mut restore: Option<PathBuf> = None;
    let mut slot_wait_fd: Option<RawFd> = None;
    let mut max_ram_mib: usize = default_slot_max_ram_mib();
    let mut ready_fd: Option<RawFd> = None;
    let mut control_sock: Option<PathBuf> = None;
    let mut control_fd: Option<RawFd> = None;
    let mut control_peer_pid: Option<u32> = None;
    let mut root_disk: Option<PathBuf> = None;
    let mut root_disk_base: Option<PathBuf> = None;
    let mut disk_layers: Vec<PathBuf> = Vec::new();
    let mut cow_store: Option<PathBuf> = None;
    let mut disk_mode = DiskMode::Auto;
    let mut disk_ram_budget: u64 = DEFAULT_DISK_RAM_BUDGET;
    let mut disk_ram_budget_explicit = false;
    let mut disk_quota: u64 = DEFAULT_DISK_QUOTA;
    let mut disk_quota_explicit = false;
    let mut disk_profile: Option<Cow3Profile> = None;
    let mut disk_conf_path: Option<PathBuf> = None;
    let mut disk_opts: Vec<String> = Vec::new();
    let mut disk_cow3_arena: Option<PathBuf> = None;
    let mut disk_cow3_snap: u64 = 0;
    let mut disk_cow3_tip_file: Option<PathBuf> = None;
    let mut disk_key_file: Option<PathBuf> = None;
    let mut auto_remove = false;
    let mut extra_disks: Vec<DiskSpec> = Vec::new();
    let mut shares: Vec<ShareConfig> = Vec::new();
    let mut notify_fd: Option<RawFd> = None;
    let mut watch_paths: Vec<PathBuf> = Vec::new();
    let mut memory_mib: usize = 1024;
    let mut cpus: usize = 1;
    let mut boot_args: Option<String> = None;
    let mut cmdline_file: Option<PathBuf> = None;
    let mut console_log: Option<PathBuf> = None;
    let mut console_max: u64 = DEFAULT_CONSOLE_MAX_BYTES;
    let mut pin_cpus: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut disk_sync = DiskSyncMode::Full;
    let mut disk_sync_explicit = false;
    let mut mac = DEFAULT_GUEST_MAC;
    let mut mac_explicit = false;
    let mut forwards: Vec<ForwardSpec> = Vec::new();
    let mut restrict = false;
    let mut net_egress: Option<String> = None;
    let mut blocked_host_ipv4: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut no_host_net = false;
    let mut hugepages = false;
    let mut isolation = IsolationProfile::Standard;
    let mut core_sched_share_pid: Option<u32> = None;
    let mut vsock_cid: Option<u64> = None;
    let mut landlock_rw: Vec<PathBuf> = Vec::new();
    let mut landlock_ro: Vec<PathBuf> = Vec::new();
    let mut gpu = false;
    let mut gpu_memory_mib: usize = 0;
    let mut gpu_bar_size: Option<u64> = None;
    let mut gpu_max_slots: u32 = DEFAULT_MAX_GPU_SLOTS;
    let mut gpu_drain_timeout: Option<Duration> = HotplugPolicy::default().gpu_drain_timeout;
    let mut gpu_worker_flag: Option<PathBuf> = None;
    let mut vk_worker_flag: Option<PathBuf> = None;
    let mut gpu_trace: Option<PathBuf> = None;
    let mut gpu_profile = GpuProfile::default();
    let mut has_gpu_profile_flag = false;
    let mut web_display_raw: Option<String> = None;
    let mut web_display_token_raw: Option<String> = None;
    let mut web_display_size_raw: Option<String> = None;
    let mut kms_display_raw: Option<String> = None;
    let mut input_evdev: Vec<EvdevSpec> = Vec::new();
    let mut input_evdev_grab = false;
    let mut npu = false;
    let mut npu_memory_mib: usize = 0;
    let mut npu_worker: Option<PathBuf> = None;

    while let Some(flag) = iter.next() {
        if flag == "--restrict" {
            restrict = true;
            continue;
        }
        if flag == "--gpu" {
            gpu = true;
            continue;
        }
        if flag == "--npu" {
            npu = true;
            continue;
        }
        if flag == "--input-evdev-grab" {
            input_evdev_grab = true;
            continue;
        }
        if flag == "--hugepages" {
            hugepages = true;
            continue;
        }
        if flag == "--rm" {
            auto_remove = true;
            continue;
        }
        if flag == "--no-host-net" {
            no_host_net = true;
            continue;
        }
        let (flag_name, inline_val) = match flag.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (flag, None),
        };
        let val = match inline_val {
            Some(v) => v,
            None => iter
                .next()
                .ok_or_else(|| format!("missing value for {flag_name}"))?,
        };
        match flag_name.as_str() {
            "--kernel" => kernel = Some(PathBuf::from(val)),
            "--initrd" => initrd = Some(PathBuf::from(val)),
            "--restore" => restore = Some(PathBuf::from(val)),
            "--slot-wait" => {
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --slot-wait '{val}'"))?;
                slot_wait_fd = Some(validate_passed_fd(fd, "--slot-wait")?);
            }
            "--max-ram-mib" => {
                max_ram_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-ram-mib '{val}'"))?;
            }
            "--ready-fd" => {
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --ready-fd '{val}'"))?;
                ready_fd = Some(validate_passed_fd(fd, "--ready-fd")?);
            }
            "--control-sock" => control_sock = Some(PathBuf::from(val)),
            "--control-fd" => {
                if control_fd.is_some() {
                    return Err("duplicate --control-fd".to_string());
                }
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --control-fd '{val}'"))?;
                control_fd = Some(validate_passed_fd(fd, "--control-fd")?);
            }
            "--control-peer-pid" => {
                let pid = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --control-peer-pid '{val}'"))?;
                if pid == 0 || pid > i32::MAX as u32 {
                    return Err(format!(
                        "--control-peer-pid '{val}' out of valid pid_t range"
                    ));
                }
                control_peer_pid = Some(pid);
            }
            "--disk" => root_disk = Some(PathBuf::from(val)),
            "--disk-base" => root_disk_base = Some(PathBuf::from(val)),
            "--disk-layer" => {
                if disk_layers.len() >= MAX_COW_CHAIN_DEPTH {
                    return Err(format!(
                        "too many --disk-layer entries (max {MAX_COW_CHAIN_DEPTH})"
                    ));
                }
                disk_layers.push(PathBuf::from(val));
            }
            "--cow-store" => cow_store = Some(PathBuf::from(val)),
            "--disk-mode" => disk_mode = DiskMode::parse(&val)?,
            "--disk-profile" | "--disk-preset" => disk_profile = Some(Cow3Profile::parse(&val)?),
            "--disk-conf" => disk_conf_path = Some(PathBuf::from(val)),
            "--disk-opt" => disk_opts.push(val),
            "--disk-cow3-arena" => disk_cow3_arena = Some(PathBuf::from(val)),
            "--disk-cow3-snap" => {
                disk_cow3_snap = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --disk-cow3-snap '{val}'"))?;
            }
            "--disk-cow3-tip-file" => disk_cow3_tip_file = Some(PathBuf::from(val)),
            "--disk-key-file" => disk_key_file = Some(PathBuf::from(val)),
            "--disk-ram-budget" => {
                disk_ram_budget = parse_byte_size(&val)?;
                disk_ram_budget_explicit = true;
            }
            "--disk-quota" => {
                disk_quota = parse_byte_size(&val)?;
                disk_quota_explicit = true;
            }
            "--isolation" => {
                let parsed = IsolationProfile::parse(&val)?;
                if parsed < isolation {
                    return Err(format!(
                        "--isolation cannot downgrade isolation from {} to {}",
                        isolation.as_str(),
                        parsed.as_str()
                    ));
                }
                isolation = parsed;
            }
            "--core-sched-share-pid" => {
                let pid = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --core-sched-share-pid '{val}'"))?;
                if pid > i32::MAX as u32 {
                    return Err(format!(
                        "--core-sched-share-pid '{val}' exceeds pid_t range"
                    ));
                }
                core_sched_share_pid = (pid > 0).then_some(pid);
            }
            "--extra-disk" => extra_disks.push(DiskSpec {
                path: PathBuf::from(val),
                read_only: false,
            }),
            "--extra-disk-ro" => extra_disks.push(DiskSpec {
                path: PathBuf::from(val),
                read_only: true,
            }),
            "--share" => shares.push(parse_share_spec(&val, false)?),
            "--share-ro" => shares.push(parse_share_spec(&val, true)?),
            "--notify-fd" => {
                if notify_fd.is_some() {
                    return Err("duplicate --notify-fd".to_string());
                }
                let fd = val
                    .parse::<RawFd>()
                    .map_err(|_| format!("invalid --notify-fd '{val}'"))?;
                validate_notify_fd(fd)?;
                notify_fd = Some(fd);
            }
            "--watch" => {
                if !val.starts_with('/') {
                    return Err(format!("bad --watch '{val}': not an absolute path"));
                }
                watch_paths.push(PathBuf::from(val));
            }
            "--memory" => {
                memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --memory '{val}'"))?;
            }
            "--cpus" => {
                cpus = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cpus '{val}'"))?;
            }
            "--boot-args" => boot_args = Some(val),
            "--cmdline-file" => cmdline_file = Some(PathBuf::from(val)),
            "--console-log" | "--console" => {
                if val == "-" {
                    console_log = None;
                } else {
                    console_log = Some(PathBuf::from(val));
                }
            }
            "--console-max" => {
                console_max = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --console-max '{val}'"))?;
            }
            "--pin-cpus" => pin_cpus = Some(val),
            "--state-file" => state_file = Some(PathBuf::from(val)),
            "--disk-sync" => {
                match val.as_str() {
                    "full" | "fsync" => disk_sync = DiskSyncMode::Full,
                    "none" => disk_sync = DiskSyncMode::None,
                    _ => {
                        return Err(format!(
                            "invalid --disk-sync '{val}' (expected full|none)"
                        ));
                    }
                }
                disk_sync_explicit = true;
            }
            "--mac" => {
                mac = parse_mac(&val)?;
                mac_explicit = true;
            }
            "--forward" => forwards.push(parse_forward(&val)?),
            "--net-egress" => {
                if val.trim().is_empty() {
                    return Err("empty value for --net-egress".to_string());
                }
                net_egress = Some(val);
            }
            "--block-host-ipv4" => {
                let ip = val
                    .trim()
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| format!("invalid --block-host-ipv4 '{val}'"))?;
                if ip.is_unspecified() {
                    return Err(
                        "invalid --block-host-ipv4: unspecified address 0.0.0.0 is not allowed"
                            .to_string(),
                    );
                }
                if !blocked_host_ipv4.contains(&ip) {
                    if blocked_host_ipv4.len() >= 256 {
                        return Err("too many --block-host-ipv4 entries (max 256)".to_string());
                    }
                    blocked_host_ipv4.push(ip);
                }
            }
            "--gpu-memory" => {
                gpu_memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --gpu-memory '{val}'"))?;
            }
            "--gpu-bar-size" => {
                gpu_bar_size = Some(parse_gpu_bar_size(&val)?);
            }
            "--gpu-max-slots" => {
                let n = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --gpu-max-slots '{val}'"))?;
                if n == 0 {
                    return Err("--gpu-max-slots must be >= 1".to_string());
                }
                gpu_max_slots = n;
            }
            "--gpu-drain-timeout" => {
                let ms = val.parse::<u64>().map_err(|_| {
                    format!("invalid --gpu-drain-timeout '{val}' (expected ms, 0 = unlimited)")
                })?;
                gpu_drain_timeout = if ms == 0 {
                    None
                } else {
                    Some(Duration::from_millis(ms))
                };
            }
            "--gpu-worker" => gpu_worker_flag = Some(PathBuf::from(val)),
            "--vk-worker" => vk_worker_flag = Some(PathBuf::from(val)),
            "--gpu-trace" => gpu_trace = Some(PathBuf::from(val)),
            "--gpu-mode" => {
                gpu_profile.mode = GpuMode::parse(&val)?;
                has_gpu_profile_flag = true;
            }
            "--vsock-cid" => {
                vsock_cid = Some(crate::virtio::vsock::parse_vsock_cid(&val)?);
            }
            "--landlock-rw" => {
                if !val.starts_with('/') || val.contains('\0') {
                    return Err(format!("bad --landlock-rw '{val}': must be an absolute path"));
                }
                if landlock_rw.len() >= 32 {
                    return Err("too many --landlock-rw entries (max 32)".to_string());
                }
                landlock_rw.push(PathBuf::from(val));
            }
            "--landlock-ro" => {
                if !val.starts_with('/') || val.contains('\0') {
                    return Err(format!("bad --landlock-ro '{val}': must be an absolute path"));
                }
                if landlock_ro.len() >= 32 {
                    return Err("too many --landlock-ro entries (max 32)".to_string());
                }
                landlock_ro.push(PathBuf::from(val));
            }
            "--gpu-min-metal" => {
                let level = parse_metal_api_level(&val)?
                    .ok_or_else(|| "empty value for --gpu-min-metal".to_string())?;
                gpu_profile.min_metal = Some(level);
                has_gpu_profile_flag = true;
            }
            "--gpu-max-metal" => {
                let level = parse_metal_api_level(&val)?
                    .ok_or_else(|| "empty value for --gpu-max-metal".to_string())?;
                gpu_profile.max_metal = Some(level);
                has_gpu_profile_flag = true;
            }
            "--gpu-min-family" => {
                let fam = GpuFamily::parse(&val)?
                    .ok_or_else(|| "empty value for --gpu-min-family".to_string())?;
                gpu_profile.min_family = Some(fam);
                has_gpu_profile_flag = true;
            }
            "--gpu-max-family" => {
                let fam = GpuFamily::parse(&val)?
                    .ok_or_else(|| "empty value for --gpu-max-family".to_string())?;
                gpu_profile.max_family = Some(fam);
                has_gpu_profile_flag = true;
            }
            "--web-display" => web_display_raw = Some(val),
            "--web-display-token" => web_display_token_raw = Some(val),
            "--web-display-size" => web_display_size_raw = Some(val),
            "--kms-display" => kms_display_raw = Some(val),
            "--input-evdev" => {
                if input_evdev.len() >= 16 {
                    return Err("too many --input-evdev entries (max 16)".to_string());
                }
                input_evdev.push(EvdevSpec::parse(&val)?);
            }
            "--npu-memory" => {
                npu_memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --npu-memory '{val}'"))?;
            }
            "--npu-worker" => npu_worker = Some(PathBuf::from(val)),
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    let max_ram_limit = probe_max_ram_bytes();
    if slot_wait_fd.is_some() {
        if restore.is_some() || kernel.is_some() || initrd.is_some() {
            return Err(
                "--slot-wait cannot be combined with --restore, --kernel, or --initrd".to_string(),
            );
        }
        let max_ram_bytes = max_ram_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| format!("--max-ram-mib {max_ram_mib} overflows"))?;
        if !(MIN_RAM_SIZE..=max_ram_limit).contains(&max_ram_bytes) {
            return Err(format!(
                "--max-ram-mib {max_ram_mib} MiB out of range ({}..={} MiB)",
                MIN_RAM_SIZE >> 20,
                max_ram_limit >> 20
            ));
        }
    } else if restore.is_some() {
        if !shares.is_empty() || notify_fd.is_some() || !watch_paths.is_empty() {
            return Err(
                "--restore cannot be combined with --share, --notify-fd, or --watch".to_string(),
            );
        }
    } else if kernel.is_none() {
        return Err("--kernel is required".to_string());
    }
    let max_cpus = probe_max_vcpus();
    if cpus == 0 || cpus > max_cpus {
        return Err(format!("--cpus {cpus} out of range 1..={max_cpus}"));
    }
    let ram_bytes = memory_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| format!("--memory {memory_mib} overflows"))?;
    if !(MIN_RAM_SIZE..=max_ram_limit).contains(&ram_bytes) {
        return Err(format!(
            "--memory {memory_mib} MiB out of range ({}..={} MiB)",
            MIN_RAM_SIZE >> 20,
            max_ram_limit >> 20
        ));
    }
    let gpu_worker = match (gpu_worker_flag, vk_worker_flag) {
        (Some(_), Some(_)) => {
            return Err("--gpu-worker and --vk-worker cannot be used together".to_string());
        }
        (Some(p), None) => Some(("--gpu-worker", p)),
        (None, Some(p)) => Some(("--vk-worker", p)),
        (None, None) => None,
    };
    if gpu_memory_mib != 0 && !gpu {
        return Err("--gpu-memory requires --gpu".to_string());
    }
    if gpu_trace.is_some() && !gpu {
        return Err("--gpu-trace requires --gpu".to_string());
    }
    if has_gpu_profile_flag && !gpu {
        return Err(
            "--gpu-mode/--gpu-min-metal/--gpu-max-metal/--gpu-min-family/--gpu-max-family require --gpu"
                .to_string(),
        );
    }
    if web_display_raw.is_none() {
        if let Ok(env_addr) = std::env::var("KIDO_WEB_DISPLAY") {
            if !env_addr.trim().is_empty() {
                web_display_raw = Some(env_addr);
            }
        }
    }
    if web_display_token_raw.is_none() {
        if let Ok(env_tok) = std::env::var("KIDO_WEB_DISPLAY_TOKEN") {
            if !env_tok.trim().is_empty() {
                web_display_token_raw = Some(env_tok);
            }
        }
    }
    if web_display_size_raw.is_none() {
        if let Ok(env_sz) = std::env::var("KIDO_WEB_DISPLAY_SIZE") {
            if !env_sz.trim().is_empty() {
                web_display_size_raw = Some(env_sz);
            }
        }
    }
    if kms_display_raw.is_none() {
        if let Ok(env_kms) = std::env::var("KIDO_KMS_DISPLAY") {
            if !env_kms.trim().is_empty() {
                kms_display_raw = Some(env_kms);
            }
        }
    }
    let kms_display = match kms_display_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() >= 160 || trimmed.contains("..") {
                return Err(format!("invalid --kms-display spec '{raw}'"));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    if kms_display.is_some() && !gpu {
        return Err("--kms-display requires --gpu".to_string());
    }
    if kms_display.is_some() && gpu_profile.mode == GpuMode::Compute {
        return Err(
            "--kms-display requires graphics capability (cannot be combined with --gpu-mode compute)"
                .to_string(),
        );
    }
    let web_display = match web_display_raw {
        Some(ref raw) => Some(web_display::parse_web_display_addr(raw)?),
        None => None,
    };
    if web_display.is_some() && !gpu {
        return Err("--web-display requires --gpu".to_string());
    }
    if web_display.is_some() && gpu_profile.mode == GpuMode::Compute {
        return Err(
            "--web-display requires graphics capability (cannot be combined with --gpu-mode compute)"
                .to_string(),
        );
    }
    if web_display_token_raw.is_some() && web_display.is_none() {
        return Err("--web-display-token requires --web-display".to_string());
    }
    if web_display_size_raw.is_some() && web_display.is_none() {
        return Err("--web-display-size requires --web-display".to_string());
    }
    if input_evdev_grab && input_evdev.is_empty() {
        return Err("--input-evdev-grab requires at least one --input-evdev".to_string());
    }
    let web_display_token = match web_display_token_raw {
        Some(ref raw) => Some(web_display::resolve_web_display_token(raw)?),
        None => None,
    };
    let web_display_size = match web_display_size_raw {
        Some(ref raw) => web_display::parse_web_display_size(raw)?,
        None => (
            web_display::DEFAULT_DISPLAY_WIDTH,
            web_display::DEFAULT_DISPLAY_HEIGHT,
        ),
    };
    gpu_profile.validate_config()?;
    let gpu_memory_explicit = gpu_memory_mib != 0;
    if gpu {
        if !gpu_memory_explicit {
            gpu_memory_mib = default_linux_gpu_mib(memory_mib, gpu_bar_size);
        }
        if !(MIN_GPU_MIB..=MAX_GPU_MIB).contains(&gpu_memory_mib) {
            return Err(format!(
                "--gpu-memory {gpu_memory_mib} MiB out of range ({MIN_GPU_MIB}..={MAX_GPU_MIB} MiB)"
            ));
        }
    }
    if npu_memory_mib != 0 && !npu {
        return Err("--npu-memory requires --npu".to_string());
    }
    if npu_worker.is_some() && !npu {
        return Err("--npu-worker requires --npu".to_string());
    }
    if npu {
        if npu_memory_mib == 0 {
            npu_memory_mib = DEFAULT_NPU_SHM_MIB;
        }
        if !(MIN_NPU_SHM_MIB..=MAX_NPU_SHM_MIB).contains(&npu_memory_mib) {
            return Err(format!(
                "--npu-memory {npu_memory_mib} MiB out of range ({MIN_NPU_SHM_MIB}..={MAX_NPU_SHM_MIB} MiB)"
            ));
        }
        if restore.is_some() {
            return Err("--npu cannot currently be combined with --restore".to_string());
        }
    }
    let mut seen_shares = std::collections::HashSet::new();
    for sh in &shares {
        if !seen_shares.insert(sh.name.as_str()) {
            return Err(format!("duplicate share name '{}'", sh.name));
        }
    }
    // Slot 3 is reserved for dormant virtio-metal; slots 26..=28 are optional virtio-input;
    // slot 29 is optional virtio-npu; slot 30 is optional virtio-vsock; slot 31 is virtio-rng.
    let input_slots = if !input_evdev.is_empty() {
        3
    } else if web_display.is_some() {
        2
    } else {
        0
    };
    let max_extra_disks = 27
        - usize::from(!shares.is_empty())
        - input_slots
        - usize::from(npu)
        - usize::from(vsock_cid.is_some());
    if extra_disks.len() > max_extra_disks {
        return Err(format!(
            "too many extra disks ({}, max {max_extra_disks})",
            extra_disks.len()
        ));
    }
    if slot_wait_fd.is_some() && (gpu || npu || !shares.is_empty() || vsock_cid.is_some()) {
        return Err(
            "--slot-wait cannot be combined with --gpu, --npu, --share, or --vsock-cid"
                .to_string(),
        );
    }
    let mut disk_cow3_patch: Option<Cow3ConfigPatch> = if disk_conf_path.is_some()
        || disk_profile.is_some()
        || !disk_opts.is_empty()
    {
        let base_iso = isolation.is_hardened().then_some(isolation);
        let (mut patch, eff_iso) = crate::virtio::cow3::resolve_cow3_cli_patch(
            disk_profile,
            disk_conf_path.as_deref(),
            &disk_opts,
            base_iso,
        )?;
        isolation = eff_iso;
        if disk_ram_budget_explicit {
            patch.ram_budget = Some(disk_ram_budget);
        } else if let Some(v) = patch.ram_budget {
            disk_ram_budget = v;
        }
        if disk_quota_explicit {
            patch.disk_quota = Some(disk_quota);
        } else if let Some(v) = patch.disk_quota {
            disk_quota = v;
        }
        if disk_sync_explicit {
            patch.sync_on_commit = Some(disk_sync != DiskSyncMode::None);
        } else if let Some(sync_on) = patch.sync_on_commit {
            disk_sync = if sync_on {
                DiskSyncMode::Full
            } else {
                DiskSyncMode::None
            };
        }
        let _ = patch.to_full_config()?;
        Some(patch)
    } else {
        None
    };

    let cow3_ephemeral = disk_cow3_patch
        .as_ref()
        .is_some_and(|p| p.profile == Some(Cow3Profile::Ephemeral));
    let resolved_disk_mode = if cow3_ephemeral && disk_mode == DiskMode::Auto {
        DiskMode::Ephemeral
    } else {
        disk_mode.resolve(auto_remove)
    };
    if disk_cow3_arena.is_some() {
        if root_disk_base.is_none() {
            return Err("--disk-cow3-arena requires --disk-base".to_string());
        }
        if !disk_layers.is_empty() || cow_store.is_some() {
            return Err(
                "--disk-cow3-arena cannot be combined with --disk-layer or --cow-store".to_string(),
            );
        }
    }
    if root_disk_base.is_some()
        && root_disk.is_none()
        && disk_cow3_arena.is_none()
        && resolved_disk_mode != DiskMode::Ephemeral
    {
        return Err(
            "--disk-base requires --disk, --disk-cow3-arena, or --disk-mode=ephemeral".to_string(),
        );
    }

    crate::hardening::validate_isolation_hardening_args(isolation, core_sched_share_pid)?;
    if slot_wait_fd.is_some() && core_sched_share_pid.is_some() {
        return Err(
            "--core-sched-share-pid cannot be combined with --slot-wait; pass core_sched_share_pid in slot claim"
                .to_string(),
        );
    }

    if let Some(cfd) = control_fd {
        for (other_flag, other_fd) in [
            ("--ready-fd", ready_fd),
            ("--slot-wait", slot_wait_fd),
            ("--notify-fd", notify_fd),
        ] {
            if other_fd == Some(cfd) {
                return Err(format!(
                    "--control-fd {cfd} conflicts with {other_flag} {cfd}"
                ));
            }
        }
    }

    let parsed_egress = crate::net::EgressPolicy::from_cli_and_env_with_blocked_hosts(
        net_egress.as_deref(),
        None,
        false,
        restrict,
        isolation.is_hardened(),
        &blocked_host_ipv4,
    )
    .map_err(|e| {
        if isolation.is_hardened() {
            format!("--isolation {}: {e}", isolation.as_str())
        } else {
            e
        }
    })?;
    if no_host_net && net_egress.is_some() && parsed_egress.mode != crate::net::EgressMode::None {
        return Err(
            "--no-host-net cannot be combined with active --net-egress (only --net-egress=none is allowed)"
                .to_string(),
        );
    }

    Ok(CliConfig {
        kernel,
        initrd,
        restore,
        slot_wait_fd,
        max_ram_mib,
        ready_fd,
        control_sock,
        control_fd,
        control_peer_pid,
        root_disk,
        root_disk_base,
        disk_layers,
        cow_store,
        disk_mode: resolved_disk_mode,
        disk_ram_budget,
        disk_ram_budget_explicit,
        disk_quota,
        disk_quota_explicit,
        disk_cow3_patch: disk_cow3_patch.take(),
        disk_cow3_arena,
        disk_cow3_snap,
        disk_cow3_tip_file,
        disk_key_file,
        auto_remove,
        extra_disks,
        shares,
        notify_fd,
        watch_paths,
        memory_mib,
        cpus,
        boot_args: boot_args.unwrap_or_default(),
        cmdline_file,
        console_log,
        console_max,
        pin_cpus,
        state_file,
        disk_sync,
        disk_sync_explicit,
        mac,
        mac_explicit,
        forwards,
        restrict,
        net_egress,
        blocked_host_ipv4,
        no_host_net,
        hugepages,
        isolation,
        core_sched_share_pid,
        vsock_cid,
        landlock_rw,
        landlock_ro,
        gpu,
        gpu_memory_mib,
        gpu_memory_explicit,
        gpu_bar_size,
        gpu_max_slots,
        gpu_drain_timeout,
        gpu_worker,
        gpu_trace,
        gpu_profile,
        web_display,
        web_display_token,
        web_display_size,
        kms_display,
        input_evdev,
        input_evdev_grab,
        npu,
        npu_memory_mib,
        npu_worker,
    })
}

pub(crate) fn write_state(path: Option<&Path>, state: &str) {
    let Some(path) = path else {
        return;
    };
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
    {
        if writeln!(f, "{state}").is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

/// Decides whether ARM64 PCI slot 3 should attach a `VirtioMetal` function.
///
/// On cold boot, attaches `VirtioMetal` ONLY when `--gpu` or `--gpu-worker` is explicitly
/// requested (never exposing a dormant GPU PCI function on standard non-GPU Linux VMs).
/// On snapshot restore, preserves slot 3 if and only if the snapshot PCI state contains it.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn should_attach_metal_slot(
    snap_has_metal: Option<bool>,
    gpu: bool,
    has_gpu_worker: bool,
    pa_bits: u32,
) -> Result<bool, String> {
    match snap_has_metal {
        Some(true) => {
            if pa_bits < 40 {
                return Err(format!(
                    "snapshot requires at least 40-bit KVM IPA for VirtioMetal 64-bit BAR (got {pa_bits}-bit)"
                ));
            }
            Ok(true)
        }
        Some(false) => {
            if gpu {
                return Err(
                    "--restore with --gpu requires a snapshot containing VirtioMetal PCI slot 3"
                        .to_string(),
                );
            }
            Ok(false)
        }
        None => {
            if gpu || has_gpu_worker {
                if pa_bits < 40 {
                    return Err(format!(
                        "--gpu requires at least 40-bit KVM IPA for 64-bit GPU shared memory BAR (got {pa_bits}-bit)"
                    ));
                }
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

pub(crate) fn resolve_boot_args(cfg: &CliConfig) -> Result<String, String> {
    if let Some(ref path) = cfg.cmdline_file {
        let mut raw = fs::read_to_string(path)
            .map_err(|e| format!("read --cmdline-file '{}': {e}", path.display()))?;
        let _ = fs::remove_file(path);
        let trimmed = raw.trim().to_string();
        unsafe {
            crate::boot::zeroize_bytes(raw.as_bytes_mut());
        }
        return Ok(trimmed);
    }
    Ok(cfg.boot_args.trim().to_string())
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn raise_nofile_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        #[cfg(target_os = "macos")]
        let targets: &[libc::rlim_t] = &[65_536, 10_240];
        #[cfg(not(target_os = "macos"))]
        let targets: &[libc::rlim_t] = &[131_072];

        for &target in targets {
            let desired = if rl.rlim_max == libc::RLIM_INFINITY {
                target
            } else {
                rl.rlim_max.min(target)
            };
            if desired <= rl.rlim_cur {
                break;
            }
            let mut next = rl;
            next.rlim_cur = desired;
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) } == 0 {
                break;
            }
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) struct FsShutdownGuard(pub(crate) Option<std::sync::Arc<crate::virtio::fs::VirtioFs>>);

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
impl Drop for FsShutdownGuard {
    fn drop(&mut self) {
        if let Some(fs) = self.0.take() {
            fs.shutdown();
        }
    }
}

#[cfg(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
))]
pub(crate) fn open_root_disk(cfg: &CliConfig, disk_idx: usize) -> Result<Option<std::sync::Arc<crate::virtio::blk::VirtioBlk>>, String> {
    use crate::virtio::blk::VirtioBlk;
    use crate::virtio::cow::{DiskMode, MemCowConfig};
    use crate::virtio::cow3::read_strict_key_file;

    let strict_key = cfg
        .disk_key_file
        .as_deref()
        .map(read_strict_key_file)
        .transpose()?;
    let resolved_mode = cfg.disk_mode.resolve(cfg.auto_remove);

    if let Some(ref arena_dir) = cfg.disk_cow3_arena {
        let base_path = cfg
            .root_disk_base
            .as_ref()
            .ok_or_else(|| "--disk-cow3-arena requires --disk-base".to_string())?;
        let ephemeral_overlay = resolved_mode == DiskMode::Ephemeral;
        let spill_dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let tip_file = if ephemeral_overlay {
            None
        } else {
            cfg.disk_cow3_tip_file.clone()
        };
        let mut c3_patch = cfg.disk_cow3_patch.clone().unwrap_or_default();
        if cfg.disk_ram_budget_explicit {
            c3_patch.ram_budget = Some(cfg.disk_ram_budget);
        }
        if cfg.disk_quota_explicit {
            c3_patch.disk_quota = Some(cfg.disk_quota);
        }
        if cfg.isolation.is_hardened() {
            c3_patch.isolation = Some(match c3_patch.isolation {
                Some(prev) => prev.max(cfg.isolation),
                None => cfg.isolation,
            });
        }
        let patch_opt = (!c3_patch.is_empty()).then_some(&c3_patch);
        let blk = VirtioBlk::open_cow3_shared(
            arena_dir,
            base_path,
            cfg.disk_cow3_snap,
            patch_opt,
            false,
            ephemeral_overlay,
            cfg.disk_sync,
            cfg.disk_sync_explicit,
            cfg.isolation,
            strict_key,
            spill_dir,
            tip_file,
            disk_idx,
        )?;
        return Ok(Some(std::sync::Arc::new(blk)));
    }

    if resolved_mode == DiskMode::Ephemeral {
        let base_path = cfg
            .root_disk_base
            .as_ref()
            .or(cfg.root_disk.as_ref())
            .ok_or_else(|| "ephemeral disk mode requires --disk-base or --disk".to_string())?;
        let spill_dir = std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir());
        let blk = VirtioBlk::open_ephemeral(
            base_path,
            &cfg.disk_layers,
            false,
            cfg.disk_sync,
            MemCowConfig {
                ram_budget: cfg.disk_ram_budget,
                disk_quota: cfg.disk_quota,
                isolation: cfg.isolation,
                spill_dir,
            },
            disk_idx,
        )?;
        return Ok(Some(std::sync::Arc::new(blk)));
    }

    let Some(ref root_path) = cfg.root_disk else {
        return Ok(None);
    };
    let blk = if cfg.root_disk_base.is_some()
        || cfg.cow_store.is_some()
        || !cfg.disk_layers.is_empty()
    {
        let mut c3_patch = cfg.disk_cow3_patch.clone().unwrap_or_default();
        if cfg.disk_ram_budget_explicit {
            c3_patch.ram_budget = Some(cfg.disk_ram_budget);
        }
        if cfg.disk_quota_explicit {
            c3_patch.disk_quota = Some(cfg.disk_quota);
        }
        let patch_opt = (!c3_patch.is_empty()).then_some(&c3_patch);
        VirtioBlk::open_cow_with_cow3_options_and_key(
            cfg.root_disk_base.as_deref(),
            root_path,
            &cfg.disk_layers,
            cfg.cow_store.as_deref(),
            patch_opt,
            strict_key.as_ref(),
            false,
            cfg.disk_sync,
            cfg.disk_sync_explicit,
            cfg.isolation,
            disk_idx,
        )?
    } else {
        VirtioBlk::open(root_path, false, cfg.disk_sync, disk_idx)?
    };
    Ok(Some(std::sync::Arc::new(blk)))
}

pub(crate) fn resolve_egress_policy_with_env(
    cfg: &CliConfig,
    env_spec: Option<&str>,
    env_strict: bool,
) -> Result<crate::net::EgressPolicy, String> {
    if cfg.no_host_net {
        if let Some(spec) = cfg.net_egress.as_deref() {
            let parsed = crate::net::EgressPolicy::from_cli_and_env_with_blocked_hosts(
                Some(spec),
                None,
                env_strict,
                cfg.restrict,
                cfg.isolation.is_hardened(),
                &cfg.blocked_host_ipv4,
            )?;
            if parsed.mode != crate::net::EgressMode::None {
                return Err(
                    "--no-host-net cannot be combined with active --net-egress (only --net-egress=none is allowed)"
                        .to_string(),
                );
            }
        }
        return Ok(crate::net::EgressPolicy::deny_all()
            .with_blocked_host_ipv4s(cfg.blocked_host_ipv4.iter().copied()));
    }
    crate::net::EgressPolicy::from_cli_and_env_with_blocked_hosts(
        cfg.net_egress.as_deref(),
        env_spec,
        env_strict,
        cfg.restrict,
        cfg.isolation.is_hardened(),
        &cfg.blocked_host_ipv4,
    )
}

pub(crate) fn resolve_egress_policy(cfg: &CliConfig) -> Result<crate::net::EgressPolicy, String> {
    let env_spec = std::env::var("KIDO_NET_EGRESS").ok();
    let env_strict = std::env::var("KIDO_ISOLATION").is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("strict") || trimmed.eq_ignore_ascii_case("tenant")
    });
    resolve_egress_policy_with_env(cfg, env_spec.as_deref(), env_strict)
}

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn build_hotplug_policy(cfg: &CliConfig) -> HotplugPolicy {
    HotplugPolicy {
        max_slots: cfg.gpu_max_slots,
        gpu_drain_timeout: cfg.gpu_drain_timeout,
        strict_isolation: cfg.isolation.is_hardened(),
        ..Default::default()
    }
}

/// Applies a validated `SlotClaim` onto `CliConfig`, resolving any `KIDOCOW3` preset/conf/opts
/// while monotonically enforcing isolation profiles (`standard < tenant < strict`).
#[cfg_attr(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)), allow(dead_code))]
pub(crate) fn apply_slot_claim(
    cfg: &mut CliConfig,
    claim: crate::slot::SlotClaim,
) -> Result<(Option<PathBuf>, Option<PathBuf>, IsolationProfile), String> {
    let env_spec = std::env::var("KIDO_NET_EGRESS").ok();
    let env_strict = std::env::var("KIDO_ISOLATION").is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("strict") || trimmed.eq_ignore_ascii_case("tenant")
    });
    apply_slot_claim_with_env(cfg, claim, env_spec.as_deref(), env_strict)
}

#[cfg_attr(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)), allow(dead_code))]
pub(crate) fn apply_slot_claim_with_env(
    cfg: &mut CliConfig,
    claim: crate::slot::SlotClaim,
    env_spec: Option<&str>,
    env_strict: bool,
) -> Result<(Option<PathBuf>, Option<PathBuf>, IsolationProfile), String> {
    if claim.isolation_explicit && claim.isolation < cfg.isolation {
        return Err(format!(
            "slot claim cannot downgrade isolation from {} to {}",
            cfg.isolation.as_str(),
            claim.isolation.as_str()
        ));
    }
    let mut eff_isolation = effective_isolation(cfg.isolation, claim.isolation);
    let resolved_conf = claim.disk_conf.as_ref().map(|p| {
        if !p.is_absolute() {
            if let Some(ref wd) = claim.work_dir {
                return wd.join(p);
            }
        }
        p.clone()
    });
    let disk_cow3_patch = if resolved_conf.is_some()
        || claim.disk_preset.is_some()
        || !claim.disk_opts.is_empty()
    {
        let base_iso = eff_isolation.is_hardened().then_some(eff_isolation);
        let (mut patch, iso) = crate::virtio::cow3::resolve_cow3_cli_patch(
            claim.disk_preset,
            resolved_conf.as_deref(),
            &claim.disk_opts,
            base_iso,
        )?;
        eff_isolation = iso;
        if claim.disk_ram_budget_explicit {
            patch.ram_budget = Some(claim.disk_ram_budget);
        }
        if claim.disk_quota_explicit {
            patch.disk_quota = Some(claim.disk_quota);
        }
        if claim.disk_sync_explicit {
            patch.sync_on_commit = Some(claim.disk_sync != DiskSyncMode::None);
        }
        let _ = patch.to_full_config()?;
        Some(patch)
    } else {
        None
    };

    crate::hardening::validate_isolation_hardening_args(
        eff_isolation,
        claim.core_sched_share_pid,
    )?;

    let cow3_ephemeral = disk_cow3_patch
        .as_ref()
        .is_some_and(|p| p.profile == Some(Cow3Profile::Ephemeral));
    let resolved_disk_mode = if cow3_ephemeral && claim.disk_mode == DiskMode::Auto {
        DiskMode::Ephemeral
    } else {
        claim.disk_mode.resolve(false)
    };
    if claim.disk_cow3_arena.is_some() {
        if claim.root_disk_base.is_none() {
            return Err("slot claim disk_cow3_arena requires disk_base".to_string());
        }
        if !claim.disk_layers.is_empty() || claim.cow_store.is_some() {
            return Err(
                "slot claim disk_cow3_arena cannot be combined with disk_layer or cow_store"
                    .to_string(),
            );
        }
    }

    let next_net_egress = if let Some(spec) = claim.net_egress {
        let parsed = crate::net::EgressPolicy::from_spec(&spec)?;
        if eff_isolation.is_hardened() {
            parsed.validate_for_hardened_isolation().map_err(|e| {
                format!(
                    "slot claim under {} isolation: {e}",
                    eff_isolation.as_str()
                )
            })?;
        }
        Some(spec)
    } else if eff_isolation.is_hardened()
        && !cfg.isolation.is_hardened()
        && cfg
            .net_egress
            .as_deref()
            .and_then(|s| crate::net::EgressPolicy::from_spec(s).ok())
            .is_some_and(|p| p.mode == crate::net::EgressMode::Standard)
    {
        // Upgrading a standard slot to tenant/strict clears any inherited standard egress policy.
        None
    } else {
        cfg.net_egress.clone()
    };
    let resolved_egress = crate::net::EgressPolicy::from_cli_and_env_with_blocked_hosts(
        next_net_egress.as_deref(),
        env_spec,
        env_strict,
        claim.restrict,
        eff_isolation.is_hardened(),
        &cfg.blocked_host_ipv4,
    )
    .map_err(|e| {
        if eff_isolation.is_hardened() {
            format!("{} slot: {e}", eff_isolation.as_str())
        } else {
            e
        }
    })?;
    if cfg.no_host_net
        && next_net_egress.is_some()
        && resolved_egress.mode != crate::net::EgressMode::None
    {
        return Err(
            "slot claim cannot enable active net_egress when --no-host-net is set".to_string(),
        );
    }

    if let Some(ref patch) = disk_cow3_patch {
        cfg.disk_ram_budget = if claim.disk_ram_budget_explicit {
            claim.disk_ram_budget
        } else {
            patch.ram_budget.unwrap_or(claim.disk_ram_budget)
        };
        cfg.disk_quota = if claim.disk_quota_explicit {
            claim.disk_quota
        } else {
            patch.disk_quota.unwrap_or(claim.disk_quota)
        };
        cfg.disk_sync = if claim.disk_sync_explicit {
            claim.disk_sync
        } else if let Some(sync_on) = patch.sync_on_commit {
            if sync_on {
                DiskSyncMode::Full
            } else {
                DiskSyncMode::None
            }
        } else {
            claim.disk_sync
        };
    } else {
        cfg.disk_ram_budget = claim.disk_ram_budget;
        cfg.disk_quota = claim.disk_quota;
        cfg.disk_sync = claim.disk_sync;
    }
    cfg.disk_ram_budget_explicit = claim.disk_ram_budget_explicit;
    cfg.disk_quota_explicit = claim.disk_quota_explicit;
    cfg.disk_sync_explicit = claim.disk_sync_explicit;

    cfg.disk_mode = resolved_disk_mode;
    cfg.root_disk = claim.root_disk;
    cfg.root_disk_base = claim.root_disk_base;
    cfg.disk_layers = claim.disk_layers;
    cfg.cow_store = claim.cow_store;
    cfg.disk_cow3_patch = disk_cow3_patch;
    cfg.disk_cow3_arena = claim.disk_cow3_arena;
    cfg.disk_cow3_snap = claim.disk_cow3_snap;
    cfg.disk_cow3_tip_file = claim.disk_cow3_tip_file;
    cfg.disk_key_file = claim.disk_key_file;
    cfg.extra_disks = claim
        .extra_disks
        .into_iter()
        .map(|d| DiskSpec {
            path: d.path,
            read_only: d.read_only,
        })
        .collect();
    if let Some(m) = claim.mac {
        cfg.mac = m;
        cfg.mac_explicit = true;
    }
    cfg.forwards = claim.forwards;
    cfg.restrict = claim.restrict;
    cfg.net_egress = next_net_egress;
    cfg.console_log = claim.console_log;
    cfg.console_max = claim.console_max;
    cfg.state_file = claim.state_file;
    cfg.control_sock = claim.control_sock;
    cfg.pin_cpus = claim.pin_cpus;
    cfg.hugepages = claim.hugepages;
    cfg.isolation = eff_isolation;
    cfg.core_sched_share_pid = claim.core_sched_share_pid;
    cfg.vsock_cid = claim.vsock_cid;
    cfg.landlock_rw = claim.landlock_rw;
    cfg.landlock_ro = claim.landlock_ro;
    Ok((claim.work_dir, claim.parent_ram, eff_isolation))
}

#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]
fn is_safe_landlock_dir(path: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let broad = [
        "/", "/tmp", "/var", "/var/tmp", "/var/lib", "/etc", "/run", "/home", "/root", "/dev",
        "/proc", "/sys", "/usr", "/bin", "/sbin", "/opt", "/srv", "/mnt",
    ];
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    let norm = if trimmed.is_empty() { "/" } else { trimmed };
    !broad.contains(&norm)
}

#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]
fn resolve_parent_dir(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let parent = abs.parent()?;
    if parent.as_os_str().is_empty() {
        std::env::current_dir().ok()
    } else {
        Some(parent.to_path_buf())
    }
}

/// Builds the per-VM Landlock filesystem allowlist covering only this VM's sandbox work
/// directory, its own KIDOCOW3 arena (if attached), explicit snapshot/migration directories,
/// and any attached `--share` roots (never sibling tenant paths or unrelated arenas).
#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]
pub(crate) fn collect_vmm_landlock_policy(cfg: &CliConfig) -> crate::hardening::LandlockPolicy {
    let mut policy = crate::hardening::LandlockPolicy::default();
    let mut inferred_work_dirs: Vec<PathBuf> = Vec::new();

    for p in [
        cfg.state_file.as_deref(),
        cfg.console_log.as_deref(),
        cfg.disk_cow3_tip_file.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(dir) = resolve_parent_dir(p) {
            if is_safe_landlock_dir(&dir) {
                policy.push_rw(dir.clone());
                if !inferred_work_dirs.contains(&dir) {
                    inferred_work_dirs.push(dir);
                }
            }
        }
    }

    if let Some(ref arena) = cfg.disk_cow3_arena {
        let abs = if arena.is_absolute() {
            arena.clone()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(arena)
        } else {
            arena.clone()
        };
        if is_safe_landlock_dir(&abs) {
            policy.push_rw(abs);
        }
    }

    if let Some(ref restore_dir) = cfg.restore {
        let abs = if restore_dir.is_absolute() {
            restore_dir.clone()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(restore_dir)
        } else {
            restore_dir.clone()
        };
        if is_safe_landlock_dir(&abs) {
            policy.push_ro(abs.clone());
        }
        if cfg.landlock_rw.is_empty() {
            if let Some(parent) = abs.parent() {
                if parent.file_name().and_then(|s| s.to_str()) == Some("snapshots")
                    && is_safe_landlock_dir(parent)
                {
                    policy.push_rw(parent.to_path_buf());
                }
            }
        }
    }

    // For standalone invocations following the standard <root>/containers/<id> or
    // tenants/<id>/sandboxes/<sb> layout without explicit --landlock-rw flags, allow
    // the runtime root's own snapshots/ directory (plus existing migrations/ and
    // paused/<sb>/ directories for sandboxes), never sibling containers/sandboxes or
    // sibling tenants.
    if cfg.landlock_rw.is_empty() {
        for wd in &inferred_work_dirs {
            if let Some(sb_parent) = wd.parent() {
                let parent_name = sb_parent.file_name().and_then(|s| s.to_str());
                if matches!(parent_name, Some("sandboxes") | Some("containers")) {
                    if let Some(root_dir) = sb_parent.parent() {
                        if is_safe_landlock_dir(root_dir) {
                            let snapshots_dir = root_dir.join("snapshots");
                            if is_safe_landlock_dir(&snapshots_dir) {
                                policy.push_rw(snapshots_dir);
                            }
                            if parent_name == Some("sandboxes") {
                                let migrations_dir = root_dir.join("migrations");
                                if migrations_dir.is_dir() && is_safe_landlock_dir(&migrations_dir)
                                {
                                    policy.push_rw(migrations_dir);
                                }
                                if let Some(sb_name) = wd.file_name() {
                                    let paused_sb = root_dir.join("paused").join(sb_name);
                                    if paused_sb.is_dir() && is_safe_landlock_dir(&paused_sb) {
                                        policy.push_rw(paused_sb);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for p in &cfg.landlock_rw {
        if is_safe_landlock_dir(p) {
            policy.push_rw(p.clone());
        }
    }
    for p in &cfg.landlock_ro {
        if is_safe_landlock_dir(p) {
            policy.push_ro(p.clone());
        }
    }

    for share in &cfg.shares {
        if share.read_only {
            policy.push_share_ro(share.path.clone());
        } else {
            policy.push_share_rw(share.path.clone());
        }
    }

    for watch_path in &cfg.watch_paths {
        if is_safe_landlock_dir(watch_path)
            && !policy.share_ro_paths.contains(watch_path)
            && !policy.share_rw_paths.contains(watch_path)
        {
            policy.push_ro(watch_path.clone());
        }
    }

    policy.no_host_net = cfg.no_host_net;
    policy
}

const MAX_STARTUP_ERR_BYTES: usize = 3800;

pub(crate) fn take_passed_fd(fd: RawFd) -> std::os::unix::io::OwnedFd {
    use std::os::unix::io::FromRawFd;
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        } else {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        std::os::unix::io::OwnedFd::from_raw_fd(fd)
    }
}

pub(crate) const MAX_CONTROL_CMD_BYTES: usize = 16_384;

/// Takes ownership of a pre-connected `--control-fd` passed by the parent supervisor,
/// enforces `FD_CLOEXEC`, verifies it is an `AF_UNIX` `SOCK_STREAM` socket, and sets it
/// non-blocking for inclusion in the main control `poll(2)` loop.
pub(crate) fn take_control_fd_stream(
    fd: RawFd,
) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::io::AsRawFd;
    let owned = take_passed_fd(fd);
    let raw = owned.as_raw_fd();
    let mut sock_type: libc::c_int = 0;
    let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("--control-fd {fd} is not a valid socket: {err}"));
    }
    if sock_type != libc::SOCK_STREAM {
        return Err(format!(
            "--control-fd {fd} must be SOCK_STREAM (got type={sock_type})"
        ));
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let name_rc = unsafe {
        libc::getsockname(
            raw,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut addr_len,
        )
    };
    if name_rc != 0 || storage.ss_family as libc::c_int != libc::AF_UNIX {
        return Err(format!("--control-fd {fd} must be an AF_UNIX socket"));
    }
    let stream = std::os::unix::net::UnixStream::from(owned);
    stream
        .set_nonblocking(true)
        .map_err(|e| format!("set --control-fd {fd} nonblocking: {e}"))?;
    Ok(stream)
}

fn resolve_control_peer_pid_with_ppid(
    explicit: Option<u32>,
    ppid: libc::pid_t,
    hardened: bool,
    uses_control_sock: bool,
) -> Result<Option<libc::pid_t>, String> {
    if !uses_control_sock {
        return Ok(None);
    }
    if let Some(pid) = explicit {
        return i32::try_from(pid)
            .ok()
            .filter(|&p| p > 0)
            .map(Some)
            .ok_or_else(|| format!("invalid --control-peer-pid {pid} (must be 1..={})", i32::MAX));
    }
    if !hardened {
        // Under standard isolation, detached CLI invocations (such as `kido run -d`) exit
        // after startup while later same-UID CLI commands (`snapshot`, `fork`, `rollback`)
        // connect to the 0600 control.sock. Same-UID + positive-PID SO_PEERCRED checks still
        // apply, and explicit --control-peer-pid above is always honored.
        return Ok(None);
    }
    if ppid > 1 {
        return Ok(Some(ppid));
    }
    Err(
        "refusing to bind --control-sock without peer PID pinning under hardened isolation when parent PID <= 1; pass --control-peer-pid <pid> or --control-fd <fd>"
            .to_string(),
    )
}

/// Resolves the expected peer PID for `control.sock` connections: always honors an explicit
/// `--control-peer-pid`, and under hardened isolation (`tenant` or `strict`) pins to `getppid()`
/// (failing closed if `getppid() <= 1`). Under `standard` isolation without `--control-peer-pid`,
/// returns `None` so later same-UID CLI commands can control a detached VM.
pub(crate) fn resolve_control_peer_pid(
    explicit: Option<u32>,
    hardened: bool,
    uses_control_sock: bool,
) -> Result<Option<libc::pid_t>, String> {
    let ppid = unsafe { libc::getppid() };
    resolve_control_peer_pid_with_ppid(explicit, ppid, hardened, uses_control_sock)
}

/// Verifies `control.sock` peer credentials: effective UID MUST equal `geteuid()`, peer PID
/// MUST be strictly positive (`> 0`, rejecting cross-PID-namespace peers), and when
/// `expected_pid` is `Some(pid)`, peer PID MUST strictly equal `pid`.
pub(crate) fn check_control_peer_cred(
    stream: &std::os::unix::net::UnixStream,
    expected_pid: Option<libc::pid_t>,
) -> bool {
    use std::os::unix::io::AsRawFd;
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0
            || len as usize != std::mem::size_of::<libc::ucred>()
            || cred.uid != unsafe { libc::geteuid() }
            || cred.pid <= 0
        {
            return false;
        }
        if let Some(pid) = expected_pid {
            return cred.pid == pid;
        }
        true
    }
    #[cfg(target_os = "macos")]
    {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) } != 0 {
            return false;
        }
        if euid != unsafe { libc::geteuid() } {
            return false;
        }
        let mut peer_pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                SOL_LOCAL,
                LOCAL_PEERPID,
                (&mut peer_pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::pid_t>() || peer_pid <= 0 {
            return false;
        }
        if let Some(pid) = expected_pid {
            return peer_pid == pid;
        }
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (stream, expected_pid);
        false
    }
}

pub(crate) enum ControlFdLine {
    Command(String),
    Invalid,
    TooLong,
}

/// Persistent line-framed RPC reader/writer over a pre-connected `--control-fd` `socketpair`.
pub(crate) struct ControlFdChannel {
    stream: std::os::unix::net::UnixStream,
    buf: Vec<u8>,
}

impl ControlFdChannel {
    pub(crate) fn new(stream: std::os::unix::net::UnixStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(256),
        }
    }

    pub(crate) fn as_raw_fd(&self) -> RawFd {
        use std::os::unix::io::AsRawFd;
        self.stream.as_raw_fd()
    }

    pub(crate) fn drain_lines(&mut self) -> (Vec<ControlFdLine>, bool) {
        use std::io::Read;
        let mut out = Vec::new();
        let mut eof = false;
        let mut tmp = [0u8; 4096];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    if self.buf.len() > MAX_CONTROL_CMD_BYTES * 2 {
                        out.push(ControlFdLine::TooLong);
                        self.buf.clear();
                        return (out, true);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    eof = true;
                    break;
                }
            }
        }
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=nl).collect();
            if line_bytes.len() > MAX_CONTROL_CMD_BYTES {
                out.push(ControlFdLine::TooLong);
            } else if line_bytes.contains(&0) {
                out.push(ControlFdLine::Invalid);
            } else if let Ok(s) = String::from_utf8(line_bytes) {
                out.push(ControlFdLine::Command(s));
            } else {
                out.push(ControlFdLine::Invalid);
            }
        }
        if self.buf.len() >= MAX_CONTROL_CMD_BYTES {
            out.push(ControlFdLine::TooLong);
            self.buf.clear();
            eof = true;
        } else if eof && !self.buf.is_empty() {
            let tail = std::mem::take(&mut self.buf);
            if tail.contains(&0) {
                out.push(ControlFdLine::Invalid);
            } else if let Ok(s) = String::from_utf8(tail) {
                out.push(ControlFdLine::Command(s));
            } else {
                out.push(ControlFdLine::Invalid);
            }
        }
        (out, eof)
    }

    pub(crate) fn write_reply(&mut self, reply: &[u8], timeout: Duration) -> bool {
        let _ = self.stream.set_nonblocking(false);
        let _ = self.stream.set_write_timeout(Some(timeout));
        let ok = self.stream.write_all(reply).is_ok() && self.stream.flush().is_ok();
        let _ = self.stream.set_nonblocking(true);
        ok
    }
}

pub(crate) fn report_startup_err(
    ready_fd: &mut Option<std::os::unix::io::OwnedFd>,
    state_file: Option<&Path>,
    msg: String,
) -> String {
    // Write terminal state BEFORE signaling ready_fd so a parent retrying or
    // falling back in the same container directory cannot race with this write.
    write_state(state_file, "error");
    if let Some(fd) = ready_fd.take() {
        let mut sanitized = msg.replace(['\r', '\n'], " ");
        if sanitized.len() > MAX_STARTUP_ERR_BYTES {
            let mut cut = MAX_STARTUP_ERR_BYTES;
            while cut > 0 && !sanitized.is_char_boundary(cut) {
                cut -= 1;
            }
            sanitized.truncate(cut);
            sanitized.push_str("...");
        }
        crate::slot::signal_ready_fd(Some(fd), &format!("ERR {sanitized}\n"));
    }
    msg
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, ecam_layout_for_ram, GicVersion};
    use crate::hardening::{
        apply_baseline_process_hardening, apply_early_slot_strict_hardening,
        apply_isolation_hardening,
    };
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{file_identity_of_file, MemoryMappingOptions, ReservedMemory, RAM_BASE};
    use crate::slot::{format_slot_ready, recv_slot_claim, write_fd_line};
    use crate::snapshot::{current_host_page_size, ParsedSnapshot, ARCH_AARCH64};

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm-slot".as_ptr(), 0, 0, 0);
    }
    let mut ctrl_fd = Some(take_passed_fd(ctrl_raw_fd));
    apply_early_slot_strict_hardening()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(RAM_BASE, max_ram_bytes).map_err(|e| {
        report_startup_err(
            &mut ctrl_fd,
            None,
            format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib),
        )
    })?;
    let mut vm = KvmVm::create_empty_slot(cfg.cpus)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let gic_str = match vm.gic_version() {
        GicVersion::V3 => "v3",
        GicVersion::V2 => "v2",
    };
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready(
        cfg.cpus,
        gic_str,
        vm.ipa_bits(),
        page_size,
        cfg.max_ram_mib,
    );
    write_fd_line(ctrl_fd.as_ref().unwrap().as_raw_fd(), &ready_line)?;

    // Leave SIGTERM/SIGINT unblocked while idle so an external signal terminates an
    // unclaimed slot immediately instead of queuing a stale shutdown into signalfd.
    let received = match recv_slot_claim(ctrl_fd.as_ref().unwrap().as_raw_fd(), cfg.console_max) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
    };

    let claim = received.claim;
    let (claim_work_dir, claim_parent_ram, eff_isolation) =
        match apply_slot_claim(&mut cfg, claim) {
            Ok(v) => v,
            Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
        };

    let mut chdir_done = claim_work_dir.is_none();
    let setup = (|| -> Result<_, String> {
        let sig_fd = setup_control_signalfd()?;
        if let Some(ref work_dir) = claim_work_dir {
            std::env::set_current_dir(work_dir)
                .map_err(|e| format!("chdir '{}': {e}", work_dir.display()))?;
            chdir_done = true;
        }
        unsafe {
            libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
        }
        if eff_isolation.is_hardened() {
            apply_isolation_hardening(eff_isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }

        let parsed = ParsedSnapshot::load_from_fds(received.state_file, received.hotset_file)?;
        if parsed.state.meta.arch_id != ARCH_AARCH64 {
            return Err(format!(
                "snapshot arch {} is not Linux KVM ARM64 ({ARCH_AARCH64})",
                parsed.state.meta.arch_id
            ));
        }
        if parsed.state.meta.host_page_size != page_size {
            return Err(format!(
                "snapshot host page size {} does not match current host page size {page_size}",
                parsed.state.meta.host_page_size
            ));
        }
        if parsed.state.meta.num_cpus as usize != cfg.cpus {
            return Err(format!(
                "slot has {} vCPUs, snapshot requires {}",
                cfg.cpus, parsed.state.meta.num_cpus
            ));
        }
        if parsed.state.meta.gic_version != vm.gic_version() {
            return Err(format!(
                "slot GIC {:?} does not match snapshot {:?}",
                vm.gic_version(),
                parsed.state.meta.gic_version
            ));
        }
        if parsed.state.meta.ipa_bits > vm.ipa_bits() {
            return Err(format!(
                "snapshot requires {}-bit IPA, slot has {}-bit IPA",
                parsed.state.meta.ipa_bits,
                vm.ipa_bits()
            ));
        }

        let ram_size = usize::try_from(parsed.state.meta.ram_size)
            .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
        let ram_meta = received
            .ram_file
            .metadata()
            .map_err(|e| format!("stat claimed ram_fd: {e}"))?;
        if !ram_meta.is_file() || ram_meta.len() != ram_size as u64 {
            return Err(format!(
                "claimed ram_fd invalid length {} (expected {ram_size})",
                ram_meta.len()
            ));
        }

        let parent_ram = claim_parent_ram
            .clone()
            .map(|p| (p, file_identity_of_file(&received.ram_file)));
        let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, eff_isolation);
        let mem = Arc::new(reserved.map_private_fixed(
            received.ram_file.as_raw_fd(),
            ram_size,
            map_opts,
        )?);
        if let Some(ref p) = claim_parent_ram {
            let _ = mem.apply_ram_weave_for_ram_path(p, map_opts)?;
        }
        drop(received.ram_file);

        vm.attach_memory(Arc::clone(&mem))?;

        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
        if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
            return Err(format!(
                "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
            ));
        }
        Ok((sig_fd, mem, ecam, pa_bits, parsed, parent_ram))
    })();

    let (sig_fd, mem, ecam, pa_bits, parsed, parent_ram) = match setup {
        Ok(v) => v,
        Err(e) => {
            let state_path = if chdir_done {
                cfg.state_file.as_deref()
            } else {
                None
            };
            return Err(report_startup_err(&mut ctrl_fd, state_path, e));
        }
    };

    // One-shot invariant: process ALWAYS exits after running one claimed VM; never recycled.
    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        Some(parsed),
        parent_ram,
        ctrl_fd,
        "CLAIMED ok\n",
    )
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    use std::sync::Arc;

    use crate::boot::{
        build_fdt, decode_pa_bits, ecam_layout_for_ram, load_kernel_and_initrd,
        read_urandom_seed, write_fdt_to_ram, zeroize_bytes, FdtConfig,
    };
    use crate::hardening::{apply_baseline_process_hardening, apply_isolation_hardening};
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{file_identity_of_file, GuestMemory, MemoryMappingOptions, RAM_BASE};
    use crate::snapshot::{
        current_host_page_size, ParsedSnapshot, SnapshotDir, ARCH_AARCH64, RAM_FILE_NAME,
    };

    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
    }

    let mut ready_fd = cfg.ready_fd.map(take_passed_fd);

    write_state(cfg.state_file.as_deref(), "starting");
    let setup = (|| -> Result<_, String> {
        if cfg.isolation.is_hardened() {
            apply_isolation_hardening(cfg.isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }
        let sig_fd = setup_control_signalfd()?;

        let (mem, vm, ecam, pa_bits, parsed_snap, parent_ram) = if let Some(ref snap_dir_path) =
            cfg.restore
        {
            // Mandatory baseline: open snapshot directory strictly read-only with O_NOFOLLOW | O_CLOEXEC.
            let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
            let parsed = ParsedSnapshot::load_from_dir(&snap_dir)?;
            if parsed.state.meta.arch_id != ARCH_AARCH64 {
                return Err(format!(
                    "snapshot arch {} is not Linux KVM ARM64 ({ARCH_AARCH64})",
                    parsed.state.meta.arch_id
                ));
            }
            let cur_page = current_host_page_size();
            if parsed.state.meta.host_page_size != cur_page {
                return Err(format!(
                    "snapshot host page size {} does not match current host page size {cur_page}",
                    parsed.state.meta.host_page_size
                ));
            }
            let ram_size = usize::try_from(parsed.state.meta.ram_size)
                .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
            let ram_file = snap_dir
                .open_file_ro(RAM_FILE_NAME)
                .map_err(|e| format!("open snapshot '{RAM_FILE_NAME}': {e}"))?;
            let ram_path = snap_dir_path.join(RAM_FILE_NAME);
            let parent_ram = Some((ram_path.clone(), file_identity_of_file(&ram_file)));
            let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation);
            let mem = Arc::new(GuestMemory::map_private_opened_file(
                parsed.state.meta.ram_base,
                &ram_file,
                ram_size,
                map_opts,
            )?);
            let _ = mem.apply_ram_weave_for_ram_path(&ram_path, map_opts)?;
            drop(ram_file);
            drop(snap_dir);

            let vm = KvmVm::create_for_restore(
                Arc::clone(&mem),
                parsed.state.meta.num_cpus as usize,
                parsed.state.meta.gic_version,
                parsed.state.meta.ipa_bits,
            )?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
                return Err(format!(
                    "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                    parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
                ));
            }
            (mem, vm, ecam, pa_bits, Some(parsed), parent_ram)
        } else {
            let mut boot_args = resolve_boot_args(&cfg)?;
            let ram_size = cfg.memory_mib * 1024 * 1024;
            let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation);
            let mem = Arc::new(
                GuestMemory::allocate_with_options(RAM_BASE, ram_size, map_opts)
                    .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
            );
            let kernel = cfg
                .kernel
                .as_ref()
                .ok_or_else(|| "--kernel is required".to_string())?;
            let loaded = load_kernel_and_initrd(&mem, kernel, cfg.initrd.as_deref())?;

            let vm = KvmVm::create(Arc::clone(&mem), cfg.cpus)?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            let ecam_end = ecam
                .base
                .checked_add(ecam.size)
                .ok_or_else(|| "ECAM address overflow".to_string())?;
            if mem.base() < ecam_end && mem.end() > ecam.base {
                return Err(format!(
                    "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                    mem.base(),
                    mem.end(),
                    ecam.base,
                    ecam_end
                ));
            }

            let rng_seed = read_urandom_seed()?;
            let mut dtb = build_fdt(&FdtConfig {
                ram_base: RAM_BASE,
                ram_size: ram_size as u64,
                cpu_mpidrs: vm.mpidrs(),
                gic_version: vm.gic_version(),
                gicr_base: vm.gicr_base(),
                gicr_size: vm.gicr_size(),
                ecam,
                boot_args: &boot_args,
                initrd_start: loaded.initrd_gpa,
                initrd_end: loaded.initrd_end,
                rng_seed,
            })?;
            let fdt_res = write_fdt_to_ram(&mem, &dtb);
            unsafe {
                zeroize_bytes(boot_args.as_bytes_mut());
            }
            drop(boot_args);
            zeroize_bytes(&mut dtb);
            drop(dtb);
            fdt_res?;

            vm.configure_vcpu0_boot(loaded.kernel_gpa)?;
            (mem, vm, ecam, pa_bits, None, None)
        };
        Ok((sig_fd, mem, vm, ecam, pa_bits, parsed_snap, parent_ram))
    })();

    let (sig_fd, mem, vm, ecam, pa_bits, parsed_snap, parent_ram) = match setup {
        Ok(v) => v,
        Err(e) => return Err(report_startup_err(&mut ready_fd, cfg.state_file.as_deref(), e)),
    };

    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        parsed_snap,
        parent_ram,
        ready_fd,
        "READY\n",
    )
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_vm(
    cfg: CliConfig,
    sig_fd: std::os::unix::io::OwnedFd,
    mem: std::sync::Arc<crate::memory::GuestMemory>,
    vm: crate::kvm::KvmVm,
    ecam: crate::boot::EcamLayout,
    pa_bits: u32,
    parsed_snap: Option<crate::snapshot::ParsedSnapshot>,
    parent_ram: Option<(PathBuf, Option<crate::memory::FileIdentity>)>,
    mut ready_fd: Option<std::os::unix::io::OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::affinity::resolve_and_pin_process;
    use crate::boot::{default_gpu_bar_size_for_pa_bits, PL011_SPI};
    use crate::hardening::apply_landlock_filesystem_confinement_for_profile;
    use crate::irq::SpiMux;
    use crate::kvm::{bind_control_socket, SnapshotContext};
    use crate::mmio::MmioBus;
    use crate::net::NetEngine;
    use crate::notify::{close_raw_fd, NotifyHandle, PreparedNotify};
    use crate::pci::{
        pci_intx_spi, PciBus, ShmBarConfig, PCI_DEVICE_VIRTIO_INPUT, PCI_DEVICE_VIRTIO_METAL,
        PCI_DEVICE_VIRTIO_RNG, PCI_DEVICE_VIRTIO_VSOCK,
    };
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::seccomp::{
        apply_seccomp_filter_for_profile, should_apply_linux_confinement, SeccompConfig,
    };
    use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
    use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
    use crate::virtio::input::evdev::{prepare_evdev_devices, spawn_evdev_readers, EvdevHostPool};
    use crate::virtio::input::{VirtioInput, VirtioInputAdapter, WebToVirtioBridge};
    use crate::virtio::metal::{
        peek_kmst_bar_size, AttachRequest, Bar4SliceMapper, ShmBacking, ShmDirtySync, VirtioMetal,
        VirtioMetalAdapter,
    };
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::npu::{VirtioNpu, VirtioNpuAdapter};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::rng::VirtioRng;
    use crate::virtio::vsock::{VirtioVsock, VirtioVsockAdapter, VSOCK_EVENT_QUEUE};

    // Open watch roots and inotify/eventfd handles before Landlock, but defer spawning the
    // `kido-notify` thread until after Landlock and seccomp-bpf confinement are active.
    let mut pending_notify: Option<PreparedNotify> = match cfg.notify_fd {
        Some(fd) if cfg.watch_paths.is_empty() => {
            close_raw_fd(fd);
            None
        }
        Some(fd) => match NotifyHandle::prepare(fd, cfg.watch_paths.clone()) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("kido-vmm: notifications off: {e}");
                None
            }
        },
        None => None,
    };
    let mut notify_handle: Option<NotifyHandle> = None;

    let mut metal_dev: Option<Arc<VirtioMetal>> = None;
    let mut web_display_srv: Option<Arc<web_display::WebDisplayServer>> = None;
    let mut evdev_pool: Option<EvdevHostPool> = None;
    let mut npu_dev: Option<Arc<VirtioNpu>> = None;
    let mut vsock_dev: Option<Arc<VirtioVsock>> = None;
    let mut fs_dev = FsShutdownGuard(None);
    let pre_run = (|| -> Result<_, String> {
        let pin_cpus = resolve_and_pin_process(cfg.pin_cpus.as_deref())?;

        // Bounded top-1 MiB synchronous hotset prefault + second-level page table pre-populate
        // before vCPU entry (async MADV_WILLNEED handles any remaining hotset tail).
        if let Some(ref parsed) = parsed_snap {
            if let Some(ref hotset) = parsed.hotset {
                let _ = mem.prefault_hotset_sync_bounded(
                    &hotset.extents,
                    crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
                let _ = vm.prefault_hotset_bounded(
                    hotset,
                    crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
            }
        }

        // Keep frozen guest MAC for initial NetEngine delivery on restore (NetEngine auto-learns
        // any updated guest MAC on first TX frame after OpForkInit).
        let net_mac = parsed_snap
            .as_ref()
            .map(|p| p.state.meta.guest_mac)
            .unwrap_or(cfg.mac);
        let device_mac = if cfg.mac_explicit { cfg.mac } else { net_mac };

        let egress_policy = resolve_egress_policy(&cfg)?;
        let net_channel = NetChannel::new();
        let mut net_engine = NetEngine::bind_with_policy(
            Arc::clone(&net_channel),
            net_mac,
            &cfg.forwards,
            crate::net::NetQuotaConfig::default(),
            egress_policy,
        )?;
        if let Some(ref ps) = parsed_snap {
            let _ = net_engine.restore_domain_ip_cache(&ps.state.devices.domain_ip_cache);
        }

        let spi_mux = SpiMux::new(vm.spi_backend());

        let sink = match cfg.console_log {
            Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
                .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
            None => ConsoleSink::stdout(),
        };
        let pl011 = Arc::new(Pl011::new(sink, spi_mux.line(PL011_SPI, 0)));
        let pl031 = Arc::new(Pl031::new());

        let mut pci_bus = PciBus::new();
        let mut disk_sizes: Vec<u64> = Vec::new();
        let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;

        let mut disk_idx = 0usize;
        if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
            disk_sizes.push(blk.disk_bytes());
            root_blk_arc = Some(Arc::clone(&blk));
            disk_idx += 1;
            let spi = pci_intx_spi(1, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioBlkAdapter(blk)),
                Arc::clone(&mem),
                spi_mux.line(spi, 1),
            ));
            pci_bus.add_virtio_device(1, vpci)?;
        }

        let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
        let net_spi = pci_intx_spi(2, 1);
        let net_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(vnet),
            Arc::clone(&mem),
            spi_mux.line(net_spi, 2),
        ));
        let net_vpci_rx = Arc::clone(&net_vpci);
        net_channel.set_wake_guest_rx(Arc::new(move || {
            net_vpci_rx.inject_queue(0);
        }));
        pci_bus.add_virtio_device(2, net_vpci)?;

        let snap_has_metal = parsed_snap.as_ref().map(|parsed| {
            parsed
                .state
                .devices
                .pci
                .slots
                .iter()
                .any(|s| s.dev_num == 3 && s.pci_device_id == PCI_DEVICE_VIRTIO_METAL)
        });
        let attach_metal_slot = should_attach_metal_slot(
            snap_has_metal,
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            pa_bits,
        )?;
        // Fail closed before creating VirtioMetal/VirtioNPU or spawning external worker subprocesses.
        let _ = should_apply_linux_confinement(
            cfg.isolation,
            attach_metal_slot,
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            cfg.npu || cfg.npu_worker.is_some(),
        )?;

        let extra_disk_slot_base: usize = if attach_metal_slot {
            let mut bar_size = cfg
                .gpu_bar_size
                .or_else(|| cfg.restore.as_deref().and_then(peek_kmst_bar_size))
                .unwrap_or_else(|| default_gpu_bar_size_for_pa_bits(pa_bits));
            if bar_size > ecam.mmio64_size {
                if cfg.gpu_bar_size.is_some() {
                    return Err(format!(
                        "--gpu-bar-size {bar_size:#x} exceeds host {pa_bits}-bit IPA 64-bit PCI MMIO window ({:#x})",
                        ecam.mmio64_size
                    ));
                }
                bar_size = ecam.mmio64_size;
            }
            let bar4_mapper = vm.bar4_mapper();
            let policy = build_hotplug_policy(&cfg);
            let metal = VirtioMetal::new_dormant(
                bar_size,
                policy,
                Some(Arc::clone(&bar4_mapper) as Arc<dyn Bar4SliceMapper>),
                cfg.gpu_worker.clone(),
                cfg.gpu_trace.clone(),
            )?;
            if let Some(bind_addr) = cfg.web_display {
                let (dw, dh) = cfg.web_display_size;
                let srv = web_display::WebDisplayServer::start(web_display::WebDisplayConfig {
                    bind_addr,
                    token: cfg.web_display_token.clone(),
                    width: dw,
                    height: dh,
                    max_viewers: web_display::DEFAULT_MAX_VIEWERS,
                })?;
                let actual = srv.local_addr();
                if let Some(tok) = srv.token() {
                    eprintln!(
                        "kido-vmm: headless web display listening on http://{actual}/?token={tok} ({dw}x{dh}, auth=enabled)"
                    );
                } else {
                    eprintln!(
                        "kido-vmm: headless web display listening on http://{actual}/ ({dw}x{dh}, auth=disabled)"
                    );
                }
                metal.set_web_display(Arc::clone(&srv));
                web_display_srv = Some(srv);
            }
            if let Some(ref kms_spec) = cfg.kms_display {
                metal.set_kms_display(kms_spec.clone());
            }
            let metal_spi = pci_intx_spi(3, 1);
            let metal_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
                Arc::clone(&mem),
                spi_mux.line(metal_spi, 3),
            ));
            metal.set_vpci(&metal_vpci);
            let shm_cfg = ShmBarConfig::new_in_window(
                bar_size,
                ecam.mmio64_base,
                ecam.mmio64_size,
                bar4_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
            )?;
            pci_bus.add_virtio_device_with_shm(3, metal_vpci, Some(shm_cfg))?;
            if parsed_snap.is_some() {
                if let Some(ref rdir) = cfg.restore {
                    let restored_gpu = metal.restore_from_snapshot_dir(rdir)?;
                    if cfg.gpu && !restored_gpu {
                        return Err(
                            "--restore with --gpu requires metal-state.kmst in snapshot directory"
                                .to_string(),
                        );
                    }
                }
            } else if cfg.gpu {
                let effective_gpu_mib = if cfg.gpu_memory_explicit {
                    cfg.gpu_memory_mib
                } else {
                    let host_ram_mib = crate::memory::probe_host_ram_bytes()
                        .map(|b| usize::try_from(b >> 20).unwrap_or(usize::MAX));
                    default_linux_gpu_mib_for(cfg.memory_mib, host_ram_mib, Some(bar_size))
                };
                let shm_bytes = (effective_gpu_mib as u64) << 20;
                metal.attach_initial_slot(AttachRequest {
                    spec: "auto".to_string(),
                    slot_id: Some(0),
                    memory_bytes: shm_bytes,
                    profile: cfg.gpu_profile.clone(),
                    ..Default::default()
                })?;
            }
            metal_dev = Some(metal);
            4
        } else {
            3
        };

        let mut next_slot = extra_disk_slot_base;
        let mut pending_fs_workers: Option<(Arc<VirtioFs>, Arc<VirtioPciDevice>)> = None;
        if !cfg.shares.is_empty() {
            let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
            let fs_slot = next_slot as u8;
            let fs_spi = pci_intx_spi(fs_slot, 1);
            let fs_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioFsAdapter(Arc::clone(&fs))),
                Arc::clone(&mem),
                spi_mux.line(fs_spi, fs_slot as u32),
            ));
            pending_fs_workers = Some((Arc::clone(&fs), Arc::clone(&fs_vpci)));
            fs_dev.0 = Some(fs);
            pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
            next_slot += 1;
        }

        for (i, spec) in cfg.extra_disks.iter().enumerate() {
            let dev_num = (next_slot + i) as u8;
            let blk = VirtioBlk::open(&spec.path, spec.read_only, cfg.disk_sync, disk_idx)?;
            disk_sizes.push(blk.disk_bytes());
            disk_idx += 1;
            let spi = pci_intx_spi(dev_num, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(blk),
                Arc::clone(&mem),
                spi_mux.line(spi, dev_num as u32),
            ));
            pci_bus.add_virtio_device(dev_num, vpci)?;
        }

        // Attach VirtIO 1.1 Input devices (keyboard + absolute tablet, plus relative mouse
        // when host evdev passthrough is configured) on slots 26..=28.
        let snap_has_input_slot = |slot: u8| -> bool {
            parsed_snap.as_ref().is_some_and(|p| {
                p.state.devices.pci.slots.iter().any(|s| {
                    s.dev_num == slot && s.pci_device_id == PCI_DEVICE_VIRTIO_INPUT
                })
            })
        };
        let prepared_evdev = if !cfg.input_evdev.is_empty() {
            prepare_evdev_devices(&cfg.input_evdev, cfg.input_evdev_grab)?
        } else {
            Vec::new()
        };
        let attach_input_base = web_display_srv.is_some()
            || cfg.kms_display.is_some()
            || !cfg.input_evdev.is_empty()
            || snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_KBD)
            || snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_TABLET);
        let attach_input_mouse =
            !cfg.input_evdev.is_empty() || snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_MOUSE);

        let mut input_kbd_dev: Option<Arc<VirtioInput>> = None;
        let mut input_tablet_dev: Option<Arc<VirtioInput>> = None;
        let mut input_mouse_dev: Option<Arc<VirtioInput>> = None;
        if attach_input_base {
            let kbd = VirtioInput::keyboard();
            let kbd_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_KBD, 1);
            let kbd_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&kbd))),
                Arc::clone(&mem),
                spi_mux.line(kbd_spi, PCI_SLOT_VIRTIO_INPUT_KBD as u32),
            ));
            kbd.set_vpci(&kbd_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_KBD, kbd_vpci)?;

            let tablet = VirtioInput::tablet();
            let tab_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_TABLET, 1);
            let tab_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&tablet))),
                Arc::clone(&mem),
                spi_mux.line(tab_spi, PCI_SLOT_VIRTIO_INPUT_TABLET as u32),
            ));
            tablet.set_vpci(&tab_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_TABLET, tab_vpci)?;

            if let Some(ref srv) = web_display_srv {
                let bridge = WebToVirtioBridge::new(Arc::clone(&kbd), Arc::clone(&tablet));
                srv.input_queue().set_on_event(Arc::new(move |ev, w, h| {
                    bridge.handle_web_event(ev, w, h);
                }));
            }
            input_kbd_dev = Some(kbd);
            input_tablet_dev = Some(tablet);
        }
        if attach_input_mouse {
            let mouse = VirtioInput::mouse();
            let mouse_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_MOUSE, 1);
            let mouse_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&mouse))),
                Arc::clone(&mem),
                spi_mux.line(mouse_spi, PCI_SLOT_VIRTIO_INPUT_MOUSE as u32),
            ));
            mouse.set_vpci(&mouse_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_MOUSE, mouse_vpci)?;
            input_mouse_dev = Some(mouse);
        }

        // Attach optional VirtioNPU at slot 29 when --npu is enabled.
        if cfg.npu {
            if pa_bits < 40 {
                return Err(format!(
                    "--npu requires at least 40-bit KVM IPA for 64-bit NPU shared memory BAR (got {pa_bits}-bit)"
                ));
            }
            let shm_bytes = (cfg.npu_memory_mib as u64) << 20;
            if shm_bytes > ecam.mmio64_size {
                return Err(format!(
                    "--npu-memory {} MiB exceeds 64-bit PCI MMIO window ({} MiB)",
                    cfg.npu_memory_mib,
                    ecam.mmio64_size >> 20
                ));
            }
            let shm = ShmBacking::new_memfd(shm_bytes)?;
            let shm_mapper = vm.shm_mapper(KVM_SLOT_VIRTIO_NPU, Arc::clone(&shm), false);
            let dirty_sync: Arc<dyn ShmDirtySync> = Arc::clone(&shm_mapper) as Arc<dyn ShmDirtySync>;
            let npu = VirtioNpu::spawn_linux(shm, cfg.npu_worker.as_deref(), Some(dirty_sync))?;
            let npu_spi = pci_intx_spi(PCI_SLOT_VIRTIO_NPU, 1);
            let npu_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioNpuAdapter(Arc::clone(&npu))),
                Arc::clone(&mem),
                spi_mux.line(npu_spi, PCI_SLOT_VIRTIO_NPU as u32),
            ));
            npu.set_vpci(&npu_vpci);
            let shm_cfg = ShmBarConfig::new_in_window(
                shm_bytes,
                ecam.mmio64_base,
                ecam.mmio64_size,
                shm_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
            )?;
            pci_bus.add_virtio_device_with_shm(PCI_SLOT_VIRTIO_NPU, npu_vpci, Some(shm_cfg))?;
            npu_dev = Some(npu);
        }

        // Attach optional Linux vhost-vsock at slot 30 only when requested (or present in snapshot).
        let snap_has_vsock = parsed_snap.as_ref().is_some_and(|p| {
            p.state.devices.pci.slots.iter().any(|s| {
                s.dev_num == PCI_SLOT_VIRTIO_VSOCK && s.pci_device_id == PCI_DEVICE_VIRTIO_VSOCK
            })
        });
        if parsed_snap.is_some() && !snap_has_vsock && cfg.vsock_cid.is_some() {
            return Err(
                "--vsock-cid cannot be added when restoring a snapshot created without virtio-vsock"
                    .to_string(),
            );
        }
        if snap_has_vsock && cfg.vsock_cid.is_none() {
            return Err(
                "snapshot includes virtio-vsock; pass --vsock-cid <CID> to restore".to_string(),
            );
        }
        let mut vsock_vpci: Option<Arc<VirtioPciDevice>> = None;
        if let Some(cid) = cfg.vsock_cid {
            let vsock = VirtioVsock::open_linux(cid, &mem)?;
            let vsock_spi = pci_intx_spi(PCI_SLOT_VIRTIO_VSOCK, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
                Arc::clone(&mem),
                spi_mux.line(vsock_spi, PCI_SLOT_VIRTIO_VSOCK as u32),
            ));
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_VSOCK, Arc::clone(&vpci))?;
            vsock_vpci = Some(vpci);
            vsock_dev = Some(vsock);
        }

        // Attach virtio-rng at slot 31 on cold boot, and on restore whenever the snapshot includes it.
        let attach_rng = match parsed_snap {
            None => true,
            Some(ref p) => p
                .state
                .devices
                .pci
                .slots
                .iter()
                .any(|s| s.dev_num == PCI_SLOT_VIRTIO_RNG && s.pci_device_id == PCI_DEVICE_VIRTIO_RNG),
        };
        let rng_vpci = if attach_rng {
            let rng = VirtioRng::new()?;
            if parsed_snap.is_some() {
                rng.reseed_for_fork()?;
            }
            let rng_spi = pci_intx_spi(PCI_SLOT_VIRTIO_RNG, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(rng),
                Arc::clone(&mem),
                spi_mux.line(rng_spi, PCI_SLOT_VIRTIO_RNG as u32),
            ));
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
            Some(vpci)
        } else {
            None
        };

        let pci_bus = Arc::new(pci_bus);

        if let Some(ref parsed) = parsed_snap {
            let snap = &parsed.state;
            if disk_sizes != snap.meta.disk_sizes {
                return Err(format!(
                    "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                    snap.meta.disk_sizes, disk_sizes
                ));
            }
            spi_mux.restore(snap.devices.spi_sources);
            pl011.restore(&snap.devices.pl011)?;
            pl031.restore(&snap.devices.pl031);
            pci_bus.restore(&snap.devices.pci)?;
            vm.restore_state(snap)?;
            // Reconcile SpiMux asserted sources with KVM vGIC line levels unconditionally
            // so SpiMux never stays out of sync with vGIC on GICv3 or GICv2 restores.
            spi_mux.sync_active_levels();
            // Push fresh 64-byte CSPRNG entropy into any queued virtio-rng descriptor immediately.
            if let Some(ref vpci) = rng_vpci {
                vpci.inject_queue(0);
            }
            // Inject VIRTIO_VSOCK_EVENT_TRANSPORT_RESET into event queue 2 after vGIC restore
            // so the guest reloads guest_cid and resets stale pre-snapshot sockets.
            if let (Some(ref vsock), Some(ref vpci)) = (&vsock_dev, &vsock_vpci) {
                vpci.inject_queue(VSOCK_EVENT_QUEUE);
                if vsock.has_pending_transport_reset() {
                    eprintln!(
                        "kido-vmm: virtio-vsock event queue has no available buffers at restore; deferring TRANSPORT_RESET"
                    );
                }
            }
        }

        let mmio = Arc::new(MmioBus::new(
            Arc::clone(&pl011),
            Arc::clone(&pl031),
            Arc::clone(&pci_bus),
            ecam,
        ));

        // Bind control.sock (or adopt pre-connected --control-fd, skipping filesystem socket
        // completely) BEFORE Landlock/seccomp and BEFORE spawning worker threads so all worker
        // threads inherit both Landlock and seccomp-bpf confinement.
        let control_peer_pid = resolve_control_peer_pid(
            cfg.control_peer_pid,
            cfg.isolation.is_hardened(),
            cfg.control_fd.is_none() && cfg.control_sock.is_some(),
        )?;
        let (ctrl_listener, ctrl_stream, active_control_sock) = match cfg.control_fd {
            Some(fd) => (None, Some(take_control_fd_stream(fd)?), None),
            None => match cfg.control_sock {
                Some(ref p) => (Some(bind_control_socket(p)?), None, Some(p.clone())),
                None => (None, None, None),
            },
        };
        if should_apply_linux_confinement(
            cfg.isolation,
            metal_dev.is_some(),
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            npu_dev.is_some() || cfg.npu || cfg.npu_worker.is_some(),
        )? {
            let landlock_policy = collect_vmm_landlock_policy(&cfg);
            apply_landlock_filesystem_confinement_for_profile(cfg.isolation, &landlock_policy)?;
            apply_seccomp_filter_for_profile(
                cfg.isolation,
                SeccompConfig {
                    allow_virtio_fs: !cfg.shares.is_empty(),
                    allow_notify: pending_notify.is_some(),
                    allow_host_net: !cfg.no_host_net,
                    self_pid: 0,
                },
            )?;
        }

        // Spawn all worker threads strictly after Landlock and seccomp-bpf confinement so
        // every thread inherits the full ruleset (Landlock has no TSYNC flag).
        if let Some(prepared) = pending_notify.take() {
            match prepared.spawn() {
                Ok(h) => notify_handle = Some(h),
                Err(e) => eprintln!("kido-vmm: notifications off: {e}"),
            }
        }
        if let (Some(ref vsock), Some(ref vpci)) = (&vsock_dev, &vsock_vpci) {
            vsock.attach_vpci(vpci);
        }
        if let Some((ref fs, ref fs_vpci)) = pending_fs_workers {
            fs.start_workers(Arc::clone(fs_vpci), Arc::clone(&mem))?;
        }
        if !prepared_evdev.is_empty() {
            if let (Some(kbd), Some(tab), Some(mouse)) =
                (input_kbd_dev, input_tablet_dev, input_mouse_dev)
            {
                evdev_pool = Some(spawn_evdev_readers(prepared_evdev, kbd, tab, mouse)?);
            }
        }
        let net_shutdown = Arc::new(AtomicBool::new(false));
        let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

        Ok((
            pin_cpus,
            disk_sizes,
            root_blk_arc,
            spi_mux,
            pl011,
            pl031,
            pci_bus,
            mmio,
            ctrl_listener,
            ctrl_stream,
            active_control_sock,
            control_peer_pid,
            net_shutdown,
            net_pause,
            net_handle,
        ))
    })();
    drop(parsed_snap);

    let (
        pin_cpus,
        disk_sizes,
        root_blk_arc,
        spi_mux,
        pl011,
        pl031,
        pci_bus,
        mmio,
        ctrl_listener,
        ctrl_stream,
        active_control_sock,
        control_peer_pid,
        net_shutdown,
        net_pause,
        net_handle,
    ) = match pre_run {
        Ok(v) => v,
        Err(e) => {
            if cfg.control_fd.is_none() {
                if let Some(ref p) = cfg.control_sock {
                    let _ = std::fs::remove_file(p);
                }
            }
            if let Some(fs) = fs_dev.0.take() {
                fs.shutdown();
            }
            if let Some(nh) = notify_handle.take() {
                nh.shutdown();
            }
            if let Some(metal) = metal_dev.take() {
                metal.shutdown();
            }
            if let Some(wd) = web_display_srv.take() {
                wd.shutdown();
            }
            if let Some(mut ep) = evdev_pool.take() {
                ep.shutdown();
            }
            drop(npu_dev.take());
            if let Some(vsock) = vsock_dev.take() {
                vsock.shutdown();
            }
            drop(sig_fd);
            return Err(report_startup_err(
                &mut ready_fd,
                cfg.state_file.as_deref(),
                e,
            ));
        }
    };

    write_state(cfg.state_file.as_deref(), "running");
    let state_pause = cfg.state_file.clone();
    let state_resume = cfg.state_file.clone();
    let pci_pause = Arc::clone(&pci_bus);
    let pl011_pause = Arc::clone(&pl011);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);
    let vsock_on_pause = vsock_dev.clone();
    let vsock_on_resume = vsock_dev.clone();

    let snap_ctx = SnapshotContext {
        control_sock: active_control_sock,
        ctrl_listener,
        ctrl_stream,
        control_peer_pid,
        allow_snapshot: cfg.shares.is_empty(),
        mem: Arc::clone(&mem),
        parent_ram,
        ecam,
        net_pause: Arc::clone(&net_pause),
        disk_sizes,
        root_blk: root_blk_arc,
        spi_mux: Arc::clone(&spi_mux),
        pl011: Arc::clone(&pl011),
        pl031: Arc::clone(&pl031),
        pci_bus: Arc::clone(&pci_bus),
        ready_msg,
        metal: metal_dev.clone(),
        vsock: vsock_dev.clone(),
    };

    let res = vm.run(
        mmio,
        &pin_cpus,
        &sig_fd,
        snap_ctx,
        &mut ready_fd,
        move || {
            if let Some(ref v) = vsock_on_pause {
                v.pause();
            }
            net_on_pause.pause();
            pci_pause.flush_all();
            pl011_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            net_on_resume.resume();
            if let Some(ref v) = vsock_on_resume {
                v.resume();
            }
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    if let Some(nh) = notify_handle.take() {
        nh.shutdown();
    }
    if let Some(metal) = metal_dev.take() {
        metal.shutdown();
    }
    if let Some(wd) = web_display_srv.take() {
        wd.shutdown();
    }
    if let Some(mut ep) = evdev_pool.take() {
        ep.shutdown();
    }
    if let Some(vsock) = vsock_dev.take() {
        vsock.shutdown();
    }
    drop(sig_fd);

    pci_bus.flush_all();
    pl011.flush();

    match res {
        Ok(()) => {
            write_state(cfg.state_file.as_deref(), "stopped");
            Ok(())
        }
        Err(e) => Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            e,
        )),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_hvf_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, ecam_layout_for_ram};
    use crate::hardening::{
        apply_baseline_process_hardening, apply_early_slot_strict_hardening,
        apply_isolation_hardening,
    };
    use crate::hvf::{
        setup_control_signal_pipe, wait_hvf_slot_ctrl_or_signal, HvfVm, SlotWaitEvent,
    };
    use crate::memory::{file_identity_of_file, MemoryMappingOptions, ReservedMemory, RAM_BASE};
    use crate::slot::{format_slot_ready, recv_slot_claim, write_fd_line};
    use crate::snapshot::{current_host_page_size, ParsedSnapshot, ARCH_HVF_AARCH64};

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut ctrl_fd = Some(take_passed_fd(ctrl_raw_fd));
    apply_early_slot_strict_hardening()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let sig_pipe = setup_control_signal_pipe()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(RAM_BASE, max_ram_bytes).map_err(|e| {
        report_startup_err(
            &mut ctrl_fd,
            None,
            format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib),
        )
    })?;
    let mut vm = HvfVm::create_empty_slot(cfg.cpus)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready(cfg.cpus, "v3", vm.ipa_bits(), page_size, cfg.max_ram_mib);
    write_fd_line(ctrl_fd.as_ref().unwrap().as_raw_fd(), &ready_line)?;

    // Poll ctrl_fd alongside sig_pipe so SIGTERM/SIGINT cleanly wakes idle warm slots.
    match wait_hvf_slot_ctrl_or_signal(ctrl_fd.as_ref().unwrap().as_raw_fd(), &sig_pipe)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?
    {
        SlotWaitEvent::Shutdown => return Ok(()),
        SlotWaitEvent::CtrlReady => {}
    }

    // Wait for exactly ONE Claim over ctrl_fd; on EOF (daemon shutdown) exit cleanly.
    let received = match recv_slot_claim(ctrl_fd.as_ref().unwrap().as_raw_fd(), cfg.console_max) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
    };

    let claim = received.claim;
    let (claim_work_dir, claim_parent_ram, eff_isolation) =
        match apply_slot_claim(&mut cfg, claim) {
            Ok(v) => v,
            Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
        };

    let mut chdir_done = claim_work_dir.is_none();
    let setup = (|| -> Result<_, String> {
        if cfg.vsock_cid.is_some() {
            return Err("--vsock-cid (vhost-vsock) is only supported on Linux KVM".to_string());
        }
        if let Some(ref work_dir) = claim_work_dir {
            std::env::set_current_dir(work_dir)
                .map_err(|e| format!("chdir '{}': {e}", work_dir.display()))?;
            chdir_done = true;
        }
        if eff_isolation.is_hardened() {
            apply_isolation_hardening(eff_isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }

        let parsed = ParsedSnapshot::load_from_fds(received.state_file, received.hotset_file)?;
        if parsed.state.meta.arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "snapshot arch {} is not macOS HVF ARM64 ({ARCH_HVF_AARCH64})",
                parsed.state.meta.arch_id
            ));
        }
        if parsed.state.meta.host_page_size != page_size {
            return Err(format!(
                "snapshot host page size {} does not match current host page size {page_size}",
                parsed.state.meta.host_page_size
            ));
        }
        if parsed.state.meta.num_cpus as usize != cfg.cpus {
            return Err(format!(
                "slot has {} vCPUs, snapshot requires {}",
                cfg.cpus, parsed.state.meta.num_cpus
            ));
        }
        if parsed.state.meta.gic_version != vm.gic_version() {
            return Err(format!(
                "slot GIC {:?} does not match snapshot {:?}",
                vm.gic_version(),
                parsed.state.meta.gic_version
            ));
        }
        if parsed.state.meta.ipa_bits > vm.ipa_bits() {
            return Err(format!(
                "snapshot requires {}-bit IPA, slot has {}-bit IPA",
                parsed.state.meta.ipa_bits,
                vm.ipa_bits()
            ));
        }

        let ram_size = usize::try_from(parsed.state.meta.ram_size)
            .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
        let ram_meta = received
            .ram_file
            .metadata()
            .map_err(|e| format!("stat claimed ram_fd: {e}"))?;
        if !ram_meta.is_file() || ram_meta.len() != ram_size as u64 {
            return Err(format!(
                "claimed ram_fd invalid length {} (expected {ram_size})",
                ram_meta.len()
            ));
        }

        let parent_ram = claim_parent_ram
            .clone()
            .map(|p| (p, file_identity_of_file(&received.ram_file)));
        let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, eff_isolation);
        let mem = Arc::new(reserved.map_private_fixed(
            received.ram_file.as_raw_fd(),
            ram_size,
            map_opts,
        )?);
        if let Some(ref p) = claim_parent_ram {
            let _ = mem.apply_ram_weave_for_ram_path(p, map_opts)?;
        }
        if let Some(ref hotset) = parsed.hotset {
            mem.advise_hot_extents_fd(received.ram_file.as_raw_fd(), &hotset.extents);
            let _ = mem.prefault_hotset_sync_bounded(
                &hotset.extents,
                crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
            );
        }
        drop(received.ram_file);

        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
        if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
            return Err(format!(
                "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
            ));
        }
        let ecam_end = ecam
            .base
            .checked_add(ecam.size)
            .ok_or_else(|| "ECAM address overflow".to_string())?;
        if mem.base() < ecam_end && mem.end() > ecam.base {
            return Err(format!(
                "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                mem.base(),
                mem.end(),
                ecam.base,
                ecam_end
            ));
        }

        vm.attach_memory(Arc::clone(&mem))?;
        Ok((mem, ecam, parsed, parent_ram))
    })();

    let (mem, ecam, parsed, parent_ram) = match setup {
        Ok(v) => v,
        Err(e) => {
            let state_path = if chdir_done {
                cfg.state_file.as_deref()
            } else {
                None
            };
            return Err(report_startup_err(&mut ctrl_fd, state_path, e));
        }
    };

    let state_file = cfg.state_file.clone();
    match run_prepared_hvf_vm(
        cfg,
        sig_pipe,
        mem,
        vm,
        ecam,
        Some(parsed),
        parent_ram,
        &mut ctrl_fd,
        "CLAIMED ok\n",
    ) {
        Ok(()) => Ok(()),
        Err(e) => Err(report_startup_err(&mut ctrl_fd, state_file.as_deref(), e)),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{
        build_fdt, decode_pa_bits, ecam_layout_for_ram, load_kernel_and_initrd,
        read_urandom_seed, write_fdt_to_ram, zeroize_bytes, FdtConfig,
    };
    use crate::hardening::{apply_baseline_process_hardening, apply_isolation_hardening};
    use crate::hvf::{setup_control_signal_pipe, HvfVm};
    use crate::memory::{file_identity_of_file, GuestMemory, MemoryMappingOptions, RAM_BASE};
    use crate::snapshot::{
        current_host_page_size, ParsedSnapshot, SnapshotDir, ARCH_HVF_AARCH64, RAM_FILE_NAME,
    };

    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    crate::hvf_qos::init_process();
    crate::hvf_qos::apply_role(crate::hvf_qos::QosRole::PrimaryCompute);
    if cfg.gpu {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--gpu on macOS uses the vz backend (KIDO_BACKEND=vz)".to_string(),
        ));
    }
    if cfg.npu {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--npu (VirtioNPU) is only supported on Linux KVM".to_string(),
        ));
    }
    if cfg.vsock_cid.is_some() {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--vsock-cid (vhost-vsock) is only supported on Linux KVM".to_string(),
        ));
    }
    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_hvf_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();

    let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
    let state_file = cfg.state_file.clone();

    write_state(state_file.as_deref(), "starting");
    let res = (|| -> Result<(), String> {
        if cfg.isolation.is_hardened() {
            apply_isolation_hardening(cfg.isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }
        let sig_pipe = setup_control_signal_pipe()?;

        let (mem, vm, ecam, parsed_snap, parent_ram) = if let Some(ref snap_dir_path) = cfg.restore {
            let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
            let parsed = ParsedSnapshot::load_from_dir(&snap_dir)?;
            if parsed.state.meta.arch_id != ARCH_HVF_AARCH64 {
                return Err(format!(
                    "snapshot arch {} is not macOS HVF ARM64 ({ARCH_HVF_AARCH64})",
                    parsed.state.meta.arch_id
                ));
            }
            let cur_page = current_host_page_size();
            if parsed.state.meta.host_page_size != cur_page {
                return Err(format!(
                    "snapshot host page size {} does not match current host page size {cur_page}",
                    parsed.state.meta.host_page_size
                ));
            }
            let ram_size = usize::try_from(parsed.state.meta.ram_size)
                .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
            let ram_file = snap_dir
                .open_file_ro(RAM_FILE_NAME)
                .map_err(|e| format!("open snapshot '{RAM_FILE_NAME}': {e}"))?;
            let ram_path = snap_dir_path.join(RAM_FILE_NAME);
            let parent_ram = Some((ram_path.clone(), file_identity_of_file(&ram_file)));
            let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation);
            let mem = Arc::new(GuestMemory::map_private_opened_file(
                parsed.state.meta.ram_base,
                &ram_file,
                ram_size,
                map_opts,
            )?);
            let _ = mem.apply_ram_weave_for_ram_path(&ram_path, map_opts)?;
            if let Some(ref hotset) = parsed.hotset {
                mem.advise_hot_extents_fd(ram_file.as_raw_fd(), &hotset.extents);
                let _ = mem.prefault_hotset_sync_bounded(
                    &hotset.extents,
                    crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
            }
            drop(ram_file);
            drop(snap_dir);

            let mut vm = HvfVm::create_empty_for_restore(
                parsed.state.meta.num_cpus as usize,
                parsed.state.meta.ipa_bits,
            )?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
                return Err(format!(
                    "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                    parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
                ));
            }
            let ecam_end = ecam
                .base
                .checked_add(ecam.size)
                .ok_or_else(|| "ECAM address overflow".to_string())?;
            if mem.base() < ecam_end && mem.end() > ecam.base {
                return Err(format!(
                    "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                    mem.base(),
                    mem.end(),
                    ecam.base,
                    ecam_end
                ));
            }
            vm.attach_memory(Arc::clone(&mem))?;
            (mem, vm, ecam, Some(parsed), parent_ram)
        } else {
            let mut boot_args = resolve_boot_args(&cfg)?;
            let ram_size = cfg.memory_mib * 1024 * 1024;
            let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation);
            let mem = Arc::new(
                GuestMemory::allocate_with_options(RAM_BASE, ram_size, map_opts)
                    .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
            );
            let kernel = cfg
                .kernel
                .as_ref()
                .ok_or_else(|| "--kernel is required".to_string())?;
            let loaded = load_kernel_and_initrd(&mem, kernel, cfg.initrd.as_deref())?;

            let vm = HvfVm::create(Arc::clone(&mem), cfg.cpus)?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            let ecam_end = ecam
                .base
                .checked_add(ecam.size)
                .ok_or_else(|| "ECAM address overflow".to_string())?;
            if mem.base() < ecam_end && mem.end() > ecam.base {
                return Err(format!(
                    "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                    mem.base(),
                    mem.end(),
                    ecam.base,
                    ecam_end
                ));
            }

            let rng_seed = read_urandom_seed()?;
            let mut dtb = build_fdt(&FdtConfig {
                ram_base: RAM_BASE,
                ram_size: ram_size as u64,
                cpu_mpidrs: vm.mpidrs(),
                gic_version: vm.gic_version(),
                gicr_base: vm.gicr_base(),
                gicr_size: vm.gicr_size(),
                ecam,
                boot_args: &boot_args,
                initrd_start: loaded.initrd_gpa,
                initrd_end: loaded.initrd_end,
                rng_seed,
            })?;
            let fdt_res = write_fdt_to_ram(&mem, &dtb);
            unsafe {
                zeroize_bytes(boot_args.as_bytes_mut());
            }
            drop(boot_args);
            zeroize_bytes(&mut dtb);
            drop(dtb);
            fdt_res?;

            vm.configure_vcpu0_boot(loaded.kernel_gpa)?;
            (mem, vm, ecam, None, None)
        };

        run_prepared_hvf_vm(
            cfg,
            sig_pipe,
            mem,
            vm,
            ecam,
            parsed_snap,
            parent_ram,
            &mut ready_fd,
            "READY\n",
        )
    })();
    match res {
        Ok(()) => Ok(()),
        Err(e) => Err(report_startup_err(&mut ready_fd, state_file.as_deref(), e)),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_hvf_vm(
    cfg: CliConfig,
    sig_pipe: crate::hvf::SignalPipe,
    mem: std::sync::Arc<crate::memory::GuestMemory>,
    vm: crate::hvf::HvfVm,
    ecam: crate::boot::EcamLayout,
    parsed_snap: Option<crate::snapshot::ParsedSnapshot>,
    parent_ram: Option<(PathBuf, Option<crate::memory::FileIdentity>)>,
    ready_fd: &mut Option<std::os::unix::io::OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::boot::PL011_SPI;
    use crate::hvf::{bind_control_socket, HvfSnapshotContext};
    use crate::irq::SpiMux;
    use crate::mmio::MmioBus;
    use crate::net::NetEngine;
    use crate::notify::close_raw_fd;
    use crate::pci::{pci_intx_spi, PciBus, PCI_DEVICE_VIRTIO_RNG};
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
    use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::rng::VirtioRng;

    if let Some(fd) = cfg.notify_fd {
        close_raw_fd(fd);
    }

    // Adopt pre-connected --control-fd (skipping filesystem socket) or bind control.sock
    // BEFORE spawning multi-threaded VirtioFs/NetEngine workers.
    let control_peer_pid = resolve_control_peer_pid(
        cfg.control_peer_pid,
        cfg.isolation.is_hardened(),
        cfg.control_fd.is_none() && cfg.control_sock.is_some(),
    )?;
    let (control_listener, control_stream, bound_sock_path) = match cfg.control_fd {
        Some(fd) => (None, Some(take_control_fd_stream(fd)?), None),
        None => match cfg.control_sock {
            Some(ref p) => (Some(bind_control_socket(p)?), None, Some(p.clone())),
            None => (None, None, None),
        },
    };
    struct SockCleanup(Option<PathBuf>);
    impl Drop for SockCleanup {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let _sock_cleanup = SockCleanup(bound_sock_path);

    let net_mac = parsed_snap
        .as_ref()
        .map(|p| p.state.meta.guest_mac)
        .unwrap_or(cfg.mac);
    let device_mac = if cfg.mac_explicit { cfg.mac } else { net_mac };

    let egress_policy = resolve_egress_policy(&cfg)?;
    let net_channel = NetChannel::new();
    let mut net_engine = NetEngine::bind_with_policy(
        Arc::clone(&net_channel),
        net_mac,
        &cfg.forwards,
        crate::net::NetQuotaConfig::default(),
        egress_policy,
    )?;
    if let Some(ref ps) = parsed_snap {
        let _ = net_engine.restore_domain_ip_cache(&ps.state.devices.domain_ip_cache);
    }

    let spi_mux = SpiMux::new(vm.spi_backend());

    let sink = match cfg.console_log {
        Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
            .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
        None => ConsoleSink::stdout(),
    };
    let pl011 = Arc::new(Pl011::new(sink, spi_mux.line(PL011_SPI, 0)));
    let pl031 = Arc::new(Pl031::new());

    let mut pci_bus = PciBus::new();
    let mut disk_sizes: Vec<u64> = Vec::new();
    let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;

    let mut disk_idx = 0usize;
    if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
        disk_sizes.push(blk.disk_bytes());
        root_blk_arc = Some(Arc::clone(&blk));
        disk_idx += 1;
        let spi = pci_intx_spi(1, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(blk)),
            Arc::clone(&mem),
            spi_mux.line(spi, 1),
        ));
        pci_bus.add_virtio_device(1, vpci)?;
    }

    let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
    let net_spi = pci_intx_spi(2, 1);
    let net_vpci = Arc::new(VirtioPciDevice::new(
        Box::new(vnet),
        Arc::clone(&mem),
        spi_mux.line(net_spi, 2),
    ));
    let net_vpci_rx = Arc::clone(&net_vpci);
    net_channel.set_wake_guest_rx(Arc::new(move || {
        net_vpci_rx.inject_queue(0);
    }));
    pci_bus.add_virtio_device(2, net_vpci)?;

    let mut fs_dev = FsShutdownGuard(None);
    let mut next_slot = 3usize;
    if !cfg.shares.is_empty() {
        let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
        let fs_slot = next_slot as u8;
        let fs_spi = pci_intx_spi(fs_slot, 1);
        let fs_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioFsAdapter(Arc::clone(&fs))),
            Arc::clone(&mem),
            spi_mux.line(fs_spi, fs_slot as u32),
        ));
        fs.start_workers(Arc::clone(&fs_vpci), Arc::clone(&mem))?;
        fs_dev.0 = Some(fs);
        pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
        next_slot += 1;
    }

    for (i, spec) in cfg.extra_disks.iter().enumerate() {
        let dev_num = (next_slot + i) as u8;
        let blk = VirtioBlk::open(&spec.path, spec.read_only, cfg.disk_sync, disk_idx)?;
        disk_sizes.push(blk.disk_bytes());
        disk_idx += 1;
        let spi = pci_intx_spi(dev_num, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(blk),
            Arc::clone(&mem),
            spi_mux.line(spi, dev_num as u32),
        ));
        pci_bus.add_virtio_device(dev_num, vpci)?;
    }

    let attach_rng = match parsed_snap {
        None => true,
        Some(ref p) => p
            .state
            .devices
            .pci
            .slots
            .iter()
            .any(|s| s.dev_num == PCI_SLOT_VIRTIO_RNG && s.pci_device_id == PCI_DEVICE_VIRTIO_RNG),
    };
    let rng_vpci = if attach_rng {
        let rng = VirtioRng::new()?;
        if parsed_snap.is_some() {
            rng.reseed_for_fork()?;
        }
        let rng_spi = pci_intx_spi(PCI_SLOT_VIRTIO_RNG, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(rng),
            Arc::clone(&mem),
            spi_mux.line(rng_spi, PCI_SLOT_VIRTIO_RNG as u32),
        ));
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
        Some(vpci)
    } else {
        None
    };

    let pci_bus = Arc::new(pci_bus);

    if let Some(ref parsed) = parsed_snap {
        let snap = &parsed.state;
        if disk_sizes != snap.meta.disk_sizes {
            return Err(format!(
                "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                snap.meta.disk_sizes, disk_sizes
            ));
        }
        spi_mux.restore(snap.devices.spi_sources);
        pl011.restore(&snap.devices.pl011)?;
        pl031.restore(&snap.devices.pl031);
        pci_bus.restore(&snap.devices.pci)?;
        vm.restore_state(snap)?;
        spi_mux.sync_active_levels();
        if let Some(ref vpci) = rng_vpci {
            vpci.inject_queue(0);
        }
    }
    drop(parsed_snap);

    let mmio = Arc::new(MmioBus::new(
        Arc::clone(&pl011),
        Arc::clone(&pl031),
        Arc::clone(&pci_bus),
        ecam,
    ));

    let net_shutdown = Arc::new(AtomicBool::new(false));
    let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

    write_state(cfg.state_file.as_deref(), "running");
    let state_pause = cfg.state_file.clone();
    let state_resume = cfg.state_file.clone();
    let pci_pause = Arc::clone(&pci_bus);
    let pl011_pause = Arc::clone(&pl011);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);

    let snap_ctx = HvfSnapshotContext {
        control_listener,
        control_stream,
        control_peer_pid,
        allow_snapshot: cfg.shares.is_empty(),
        mem: Arc::clone(&mem),
        parent_ram,
        ecam,
        net_pause: Arc::clone(&net_pause),
        disk_sizes,
        root_blk: root_blk_arc,
        spi_mux: Arc::clone(&spi_mux),
        pl011: Arc::clone(&pl011),
        pl031: Arc::clone(&pl031),
        pci_bus: Arc::clone(&pci_bus),
        ready_msg,
    };

    let res = vm.run(
        mmio,
        &sig_pipe,
        snap_ctx,
        ready_fd,
        move || {
            net_on_pause.pause();
            pci_pause.flush_all();
            pl011_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            net_on_resume.resume();
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    drop(sig_pipe);

    pci_bus.flush_all();
    pl011.flush();

    match res {
        Ok(()) => {
            write_state(cfg.state_file.as_deref(), "stopped");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    x86_64::kvm::run_vm(cfg)
}

#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)))]
fn run_vm(_cfg: CliConfig) -> Result<(), String> {
    Err("kido-vmm execution requires Linux aarch64, Linux x86_64, or macOS aarch64".to_string())
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 && raw_args[1] == "--version" {
        println!("kido-vmm {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "cow3" {
        if let Err(e) = crate::virtio::cow3::run_cow3_cli(&raw_args[2..]) {
            eprintln!("kido-vmm cow3: {e}");
            std::process::exit(1);
        }
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "migration" {
        if let Err(e) = crate::migration::run_migration_cli(&raw_args[2..]) {
            eprintln!("kido-vmm migration: {e}");
            std::process::exit(1);
        }
        return;
    }
    if raw_args.len() <= 1 || raw_args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }
    let cfg = match parse_args(raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kido-vmm: {e}");
            usage();
        }
    };
    if let Err(e) = resolve_egress_policy(&cfg) {
        eprintln!("kido-vmm: {e}");
        std::process::exit(1);
    }
    if let Err(e) = run_vm(cfg) {
        eprintln!("kido-vmm: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ForwardProto;

    #[test]
    fn cli_parses_all_m0_m1_m2_flags() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/boot/kernel",
                "--initrd",
                "/boot/initrd.cpio",
                "--disk",
                "/var/root.img",
                "--extra-disk",
                "/var/rw.img",
                "--extra-disk-ro",
                "/var/ro.img",
                "--memory",
                "1024",
                "--cpus",
                "4",
                "--boot-args",
                "serial=3 ext4-uuid=test",
                "--console-log",
                "/tmp/console.log",
                "--pin-cpus",
                "4-7",
                "--mac",
                "02:dc:72:01:02:03",
                "--forward",
                "tcp:127.0.0.1:12345:1023",
                "--forward",
                "udp:127.0.0.1:9999:10.0.2.15:9999",
                "--restrict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        assert_eq!(cfg.kernel, Some(PathBuf::from("/boot/kernel")));
        assert_eq!(cfg.initrd, Some(PathBuf::from("/boot/initrd.cpio")));
        assert_eq!(cfg.root_disk, Some(PathBuf::from("/var/root.img")));
        assert_eq!(cfg.extra_disks.len(), 2);
        assert!(!cfg.extra_disks[0].read_only);
        assert!(cfg.extra_disks[1].read_only);
        assert_eq!(cfg.memory_mib, 1024);
        assert_eq!(cfg.cpus, 4);
        assert_eq!(cfg.mac, [0x02, 0xdc, 0x72, 0x01, 0x02, 0x03]);
        assert_eq!(cfg.forwards.len(), 2);
        assert_eq!(cfg.forwards[0].proto, ForwardProto::Tcp);
        assert_eq!(cfg.forwards[1].proto, ForwardProto::Udp);
        assert!(cfg.restrict);
    }

    #[test]
    fn cli_parses_restore_and_control_sock_and_allows_restore_with_gpu() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--control-sock",
                "control.sock",
                "--disk",
                "disk.cow",
                "--disk-base",
                "base.img",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.restore, Some(PathBuf::from("/var/snapshots/s1")));
        assert_eq!(cfg.control_sock, Some(PathBuf::from("control.sock")));
        assert!(cfg.kernel.is_none());
        assert!(cfg.initrd.is_none());

        let gpu_cfg = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--gpu",
                "--gpu-worker",
                "/usr/local/bin/kido-vk-worker",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(gpu_cfg.gpu);
        assert_eq!(gpu_cfg.restore, Some(PathBuf::from("/var/snapshots/s1")));
        assert!(parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--share",
                "m0=/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--restore",
                "/var/snapshots/s1",
                "--watch",
                "/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn cmdline_file_is_read_and_immediately_unlinked() {
        let path = std::env::temp_dir().join(format!(
            "kido-vmm-cmdline-test-{}.txt",
            std::process::id()
        ));
        fs::write(&path, "serial=3 kido_secret=supersecret\n").unwrap();
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--cmdline-file",
                path.to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let args = resolve_boot_args(&cfg).unwrap();
        assert_eq!(args, "serial=3 kido_secret=supersecret");
        assert!(!path.exists());
    }

    #[test]
    fn cli_parses_shares_and_rejects_invalid_or_duplicate() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=/tmp/rw",
                "--share-ro",
                "m1=/tmp/ro",
                "--watch",
                "/tmp/rw",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.shares.len(), 2);
        assert_eq!(cfg.shares[0].name, "m0");
        assert!(!cfg.shares[0].read_only);
        assert_eq!(cfg.shares[1].name, "m1");
        assert!(cfg.shares[1].read_only);
        assert_eq!(cfg.watch_paths, vec![PathBuf::from("/tmp/rw")]);

        // Duplicate share name rejected
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=/tmp/a",
                "--share-ro",
                "m0=/tmp/b",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // Relative share path or traversal share name rejected
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "../evil=/tmp/a",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--share",
                "m0=relative/dir",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn gpu_memory_default_scales_with_ram_and_allows_explicit_override() {
        let small = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "1024", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(small.gpu_memory_mib, 512);

        let medium = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "2048", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(medium.gpu_memory_mib, 1024);

        let large = parse_args(
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i", "--memory", "4096", "--gpu"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(large.gpu_memory_mib, 2048);

        let explicit = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--memory",
                "4096",
                "--gpu",
                "--gpu-memory",
                "1536",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(explicit.gpu_memory_mib, 1536);
    }

    #[test]
    fn gpu_worker_flags_and_conflict_rejection() {
        let primary = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-worker",
                "/usr/libexec/example/metal-worker",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            primary.gpu_worker,
            Some(("--gpu-worker", PathBuf::from("/usr/libexec/example/metal-worker")))
        );

        let alias = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--vk-worker",
                "/usr/libexec/kido/kido-vk-worker",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            alias.gpu_worker,
            Some(("--vk-worker", PathBuf::from("/usr/libexec/kido/kido-vk-worker")))
        );

        let conflict = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-worker",
                "/a",
                "--vk-worker",
                "/b",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(conflict.is_err());
        assert!(conflict.unwrap_err().contains("cannot be used together"));
    }

    #[test]
    fn gpu_trace_flag_requires_gpu_and_parses_path() {
        let missing_gpu = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-trace",
                "/tmp/trace.json",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(missing_gpu.is_err());
        assert!(missing_gpu.unwrap_err().contains("--gpu-trace requires --gpu"));

        let ok = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-trace",
                "/tmp/trace.json",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ok.gpu_trace, Some(PathBuf::from("/tmp/trace.json")));
    }

    #[test]
    fn cli_parses_slot_wait_cow_and_isolation_flags() {
        use crate::virtio::cow::{DiskMode, IsolationProfile};

        let slot = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--cpus",
                "4",
                "--max-ram-mib",
                "2048",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(slot.slot_wait_fd, Some(3));
        assert_eq!(slot.cpus, 4);
        assert_eq!(slot.max_ram_mib, 2048);
        assert_eq!(slot.isolation, IsolationProfile::Strict);

        // --slot-wait conflicts with --restore and --gpu
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--restore", "/tmp/snap"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--gpu"]
                .into_iter()
                .map(String::from)
        )
        .is_err());

        // Ephemeral fork restore flags + ready-fd + hugepages + layers
        let ephem = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/tmp/snap",
                "--ready-fd",
                "4",
                "--disk-mode",
                "auto",
                "--rm",
                "--disk-base",
                "/tmp/base.img",
                "--disk-layer",
                "/tmp/l1.cow",
                "--disk-ram-budget",
                "64M",
                "--disk-quota",
                "512M",
                "--hugepages",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ephem.ready_fd, Some(4));
        assert_eq!(ephem.disk_mode, DiskMode::Ephemeral);
        assert_eq!(ephem.disk_ram_budget, 64 * 1024 * 1024);
        assert_eq!(ephem.disk_quota, 512 * 1024 * 1024);
        assert!(ephem.hugepages);
        assert_eq!(ephem.isolation, IsolationProfile::Strict);
        assert_eq!(ephem.disk_layers, vec![PathBuf::from("/tmp/l1.cow")]);

        // --disk-mode=auto without --rm resolves deterministically to Persistent
        let persist = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/tmp/snap",
                "--disk-mode",
                "auto",
                "--disk",
                "/tmp/disk.img",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(persist.disk_mode, DiskMode::Persistent);
        assert!(!persist.hugepages);
    }

    #[test]
    fn gpu_bar_size_and_max_slots_flags_parse_and_validate() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-bar-size",
                "1T",
                "--gpu-max-slots",
                "64",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cfg.gpu_bar_size, Some(1u64 << 40));
        assert_eq!(cfg.gpu_max_slots, 64);

        let bar4t = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-bar-size",
                "4TiB",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(bar4t.gpu_bar_size, Some(4u64 << 40));

        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-max-slots",
                "0",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn gpu_profile_flags_require_gpu_and_validate() {
        let missing = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu-mode",
                "compute",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(missing.is_err());
        assert!(missing.unwrap_err().contains("require --gpu"));

        let contradictory = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-min-metal",
                "4",
                "--gpu-max-metal",
                "3",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(contradictory.is_err());
        assert!(contradictory.unwrap_err().contains("exceeds"));

        let bad_fam = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-min-family",
                "apple9",
                "--gpu-max-family",
                "apple7",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(bad_fam.is_err());
        assert!(bad_fam.unwrap_err().contains("exceeds"));

        let ok = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--initrd",
                "/i",
                "--gpu",
                "--gpu-mode",
                "compute",
                "--gpu-min-metal",
                "2",
                "--gpu-max-metal",
                "metal3",
                "--gpu-min-family",
                "common3",
                "--gpu-max-family",
                "apple7",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(ok.gpu_profile.mode, GpuMode::Compute);
        assert_eq!(ok.gpu_profile.min_metal, Some(2));
        assert_eq!(ok.gpu_profile.max_metal, Some(3));
        assert_eq!(ok.gpu_profile.min_family, Some(GpuFamily::Common(3)));
        assert_eq!(ok.gpu_profile.max_family, Some(GpuFamily::Apple(7)));
    }

    #[test]
    fn report_startup_err_writes_sanitized_err_and_state() {
        use std::io::Read;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let mut reader = unsafe { fs::File::from_raw_fd(fds[0]) };
        let passed = take_passed_fd(fds[1]);
        let fd_flags = unsafe { libc::fcntl(passed.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
        let mut ready_fd = Some(passed);

        let state_path = std::env::temp_dir().join(format!(
            "kido-vmm-startup-err-test-{}.state",
            std::process::id()
        ));
        let _ = fs::remove_file(&state_path);

        let returned = report_startup_err(
            &mut ready_fd,
            Some(&state_path),
            "bind tcp forward 127.0.0.1:41234 -> 1023:\nAddress already in use\r".to_string(),
        );
        assert!(ready_fd.is_none());
        assert!(returned.contains("Address already in use"));

        let mut buf = String::new();
        reader.read_to_string(&mut buf).unwrap();
        assert_eq!(
            buf,
            "ERR bind tcp forward 127.0.0.1:41234 -> 1023: Address already in use \n"
        );
        assert_eq!(fs::read_to_string(&state_path).unwrap(), "error\n");
        let _ = fs::remove_file(&state_path);

        // Oversized multi-byte UTF-8 message must truncate safely within PIPE_BUF / 4096B reader cap.
        let mut fds2 = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds2.as_mut_ptr()) }, 0);
        let mut reader2 = unsafe { fs::File::from_raw_fd(fds2[0]) };
        let mut ready_fd2 = Some(take_passed_fd(fds2[1]));
        let huge = "e".repeat(3799) + "\u{3042}".repeat(500).as_str();
        let _ = report_startup_err(&mut ready_fd2, None, huge);
        let mut buf2 = String::new();
        reader2.read_to_string(&mut buf2).unwrap();
        assert!(buf2.starts_with("ERR "));
        assert!(buf2.ends_with("...\n"));
        assert!(buf2.len() <= 4096);
    }

    #[test]
    fn snapshot_cmd_parser_and_strict_non_downgrade() {
        assert_eq!(
            parse_snapshot_cmd("/tmp/snap dir").unwrap(),
            ("/tmp/snap dir", None)
        );
        assert_eq!(
            parse_snapshot_cmd("/tmp/snap dir\t/tmp/parent/ram.bin").unwrap(),
            ("/tmp/snap dir", Some(Path::new("/tmp/parent/ram.bin")))
        );
        assert!(parse_snapshot_cmd("\t/tmp/parent/ram.bin").is_err());
        assert!(parse_snapshot_cmd("/tmp/snap\t").is_err());
        assert!(parse_snapshot_cmd("/tmp/a\t/tmp/b\t/tmp/c").is_err());

        assert_eq!(
            effective_isolation(IsolationProfile::Standard, IsolationProfile::Standard),
            IsolationProfile::Standard
        );
        assert_eq!(
            effective_isolation(IsolationProfile::Standard, IsolationProfile::Strict),
            IsolationProfile::Strict
        );
        assert_eq!(
            effective_isolation(IsolationProfile::Strict, IsolationProfile::Standard),
            IsolationProfile::Strict
        );
        assert_eq!(
            effective_isolation(IsolationProfile::Strict, IsolationProfile::Strict),
            IsolationProfile::Strict
        );
    }

    #[test]
    fn uncapped_linux_gpu_memory_default_and_bar4_clamping() {
        assert_eq!(default_linux_gpu_mib_for(512, None, None), 512);
        assert_eq!(default_linux_gpu_mib_for(4096, None, None), 2048);
        assert_eq!(default_linux_gpu_mib_for(16384, None, None), 8192);
        assert_eq!(
            default_linux_gpu_mib_for(65536, Some(65536), None),
            32768
        );
        // Host RAM 75% soft clamp avoids oversubscribing smaller hosts.
        assert_eq!(
            default_linux_gpu_mib_for(65536, Some(16384), None),
            12288
        );
        // BAR4 aperture ceiling is always respected.
        assert_eq!(
            default_linux_gpu_mib_for(16384, Some(65536), Some(2u64 << 30)),
            2048
        );
        assert_eq!(
            default_linux_gpu_mib_for(64, Some(64), Some(64u64 << 20)),
            64
        );
    }

    #[test]
    fn gpu_drain_timeout_cli_and_oss_hotplug_defaults() {
        let base = vec![
            "kido-vmm".to_string(),
            "--kernel".to_string(),
            "/tmp/k".to_string(),
            "--disk".to_string(),
            "/tmp/d".to_string(),
        ];
        let def_cfg = parse_args(base.clone()).unwrap();
        assert_eq!(
            def_cfg.gpu_drain_timeout,
            Some(std::time::Duration::from_secs(30))
        );

        let mut unlimited_args = base.clone();
        unlimited_args.extend(["--gpu-drain-timeout".to_string(), "0".to_string()]);
        assert_eq!(parse_args(unlimited_args).unwrap().gpu_drain_timeout, None);

        let mut custom_args = base.clone();
        custom_args.extend(["--gpu-drain-timeout".to_string(), "5000".to_string()]);
        assert_eq!(
            parse_args(custom_args).unwrap().gpu_drain_timeout,
            Some(std::time::Duration::from_millis(5000))
        );

        let mut bad_args = base.clone();
        bad_args.extend(["--gpu-drain-timeout".to_string(), "nope".to_string()]);
        assert!(parse_args(bad_args).is_err());

        // Verify OSS HotplugPolicy defaults inherited by main.rs are unrestricted.
        let policy = virtio::metal::HotplugPolicy::default();
        assert_eq!(policy.max_slots, u32::MAX);
        assert_eq!(policy.rate_per_sec, 0.0);
        assert_eq!(policy.rate_burst, 0.0);
        assert_eq!(policy.prewarm_pool_cap, usize::MAX);
        assert_eq!(policy.gpu_drain_timeout, Some(std::time::Duration::from_secs(30)));

        // Verify hardware-probed vCPU limit accepts >32 vCPUs whenever the host supports it.
        let hw_max = probe_max_vcpus();
        assert!(hw_max >= 1);
        if hw_max >= 48 {
            let mut big_cpu_args = base.clone();
            big_cpu_args.extend(["--cpus".to_string(), hw_max.to_string()]);
            assert_eq!(parse_args(big_cpu_args).unwrap().cpus, hw_max);
        }
        let mut over_cpu_args = base;
        over_cpu_args.extend(["--cpus".to_string(), (hw_max + 1).to_string()]);
        assert!(parse_args(over_cpu_args).is_err());
    }

    #[test]
    fn parse_args_cow3_conf_precedence_strict_monotonic_and_ephemeral_profile() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vmm-cow3-cli-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let conf_path = dir.join("disk.conf");
        fs::write(
            &conf_path,
            "profile = ephemeral\nisolation = strict\nram_budget = 32MiB\ndisk_quota = 512MiB\nsync_mode = none\n",
        )
        .unwrap();

        let base = vec![
            "kido-vmm".to_string(),
            "--kernel".to_string(),
            "/tmp/k".to_string(),
            "--disk-base".to_string(),
            "/tmp/b".to_string(),
        ];

        // 1. Conf file settings must NOT be clobbered by default CLI values.
        let mut from_conf = base.clone();
        from_conf.extend(["--disk-conf".to_string(), conf_path.display().to_string()]);
        let parsed = parse_args(from_conf).unwrap();
        assert_eq!(parsed.isolation, IsolationProfile::Strict);
        assert_eq!(parsed.disk_mode, DiskMode::Ephemeral);
        assert_eq!(parsed.disk_ram_budget, 32 * 1024 * 1024);
        assert_eq!(parsed.disk_quota, 512 * 1024 * 1024);
        assert_eq!(parsed.disk_sync, DiskSyncMode::None);
        assert!(!parsed.disk_sync_explicit);
        let c3 = parsed.disk_cow3_patch.unwrap();
        assert_eq!(c3.isolation, Some(IsolationProfile::Strict));
        assert_eq!(c3.sync_on_commit, Some(false));

        // 2. --disk-opt cannot downgrade strict isolation set via --disk-conf or --isolation=strict,
        // including comma-separated opts or repeated --isolation flags.
        let mut downgrade_conf = base.clone();
        downgrade_conf.extend([
            "--disk-conf".to_string(),
            conf_path.display().to_string(),
            "--disk-opt".to_string(),
            "isolation=standard".to_string(),
        ]);
        assert!(parse_args(downgrade_conf).is_err());

        let mut downgrade_cli = base.clone();
        downgrade_cli.extend([
            "--isolation".to_string(),
            "strict".to_string(),
            "--disk-opt".to_string(),
            "isolation=standard".to_string(),
        ]);
        assert!(parse_args(downgrade_cli).is_err());

        let mut downgrade_comma = base.clone();
        downgrade_comma.extend([
            "--disk-opt".to_string(),
            "isolation=strict,isolation=standard".to_string(),
        ]);
        assert!(parse_args(downgrade_comma).is_err());

        let mut downgrade_repeated_flag = base.clone();
        downgrade_repeated_flag.extend([
            "--isolation".to_string(),
            "strict".to_string(),
            "--isolation".to_string(),
            "standard".to_string(),
        ]);
        assert!(parse_args(downgrade_repeated_flag).is_err());

        // 3. Explicit CLI flags override conf file values.
        let mut override_cli = base;
        override_cli.extend([
            "--disk-conf".to_string(),
            conf_path.display().to_string(),
            "--disk-ram-budget".to_string(),
            "16MiB".to_string(),
            "--disk-sync".to_string(),
            "full".to_string(),
        ]);
        let parsed2 = parse_args(override_cli).unwrap();
        assert_eq!(parsed2.disk_ram_budget, 16 * 1024 * 1024);
        assert_eq!(parsed2.disk_sync, DiskSyncMode::Full);
        assert!(parsed2.disk_sync_explicit);
        assert_eq!(parsed2.disk_cow3_patch.unwrap().sync_on_commit, Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_args_and_apply_slot_claim_cow3_preset_alias_and_strict_monotonic() {
        let parsed = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--disk-base",
                "/tmp/arena/base.img",
                "--disk-cow3-arena",
                "/tmp/arena",
                "--disk-cow3-snap",
                "17",
                "--disk-cow3-tip-file",
                "/tmp/ctr/cow3.tip",
                "--disk-key-file",
                "/tmp/arena/master.key",
                "--disk-preset",
                "large-blob",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(parsed.disk_cow3_arena, Some(PathBuf::from("/tmp/arena")));
        assert_eq!(parsed.disk_cow3_snap, 17);
        assert_eq!(
            parsed.disk_cow3_tip_file,
            Some(PathBuf::from("/tmp/ctr/cow3.tip"))
        );
        assert_eq!(
            parsed.disk_key_file,
            Some(PathBuf::from("/tmp/arena/master.key"))
        );
        assert_eq!(parsed.isolation, IsolationProfile::Strict);
        assert_eq!(
            parsed.disk_cow3_patch.as_ref().unwrap().profile,
            Some(Cow3Profile::LargeBlob)
        );

        // --disk-cow3-arena without --disk-base must fail.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--disk-cow3-arena",
                "/tmp/arena",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());

        // Slot claim cannot downgrade strict slot isolation via disk_opt.
        let mut slot_cfg = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let downgrade_claim = crate::slot::parse_slot_claim(
            "CLAIM\ndisk_base=/tmp/a/base.img\ndisk_cow3_arena=/tmp/a\ndisk_opt=isolation=standard\nEND\n",
            1024,
        )
        .unwrap();
        assert!(apply_slot_claim(&mut slot_cfg, downgrade_claim).is_err());

        let valid_claim = crate::slot::parse_slot_claim(
            "CLAIM\ndisk_mode=persistent\ndisk_base=/tmp/a/base.img\ndisk_cow3_arena=/tmp/a\ndisk_cow3_snap=9\ndisk_key_file=/tmp/a/master.key\ndisk_preset=balanced\nEND\n",
            1024,
        )
        .unwrap();
        let (_, _, eff_iso) = apply_slot_claim(&mut slot_cfg, valid_claim).unwrap();
        assert_eq!(eff_iso, IsolationProfile::Strict);
        assert_eq!(slot_cfg.disk_cow3_snap, 9);
        assert_eq!(
            slot_cfg.disk_cow3_arena,
            Some(PathBuf::from("/tmp/a"))
        );
        assert_eq!(
            slot_cfg.disk_key_file,
            Some(PathBuf::from("/tmp/a/master.key"))
        );
    }

    #[test]
    fn parse_args_net_egress_strict_default_override_and_hotplug_policy() {
        // Strict isolation defaults egress to public-only and enables strict GPU hotplug policy.
        let strict_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "strict",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(strict_cfg.net_egress, None);
        let strict_egress = resolve_egress_policy_with_env(&strict_cfg, None, false).unwrap();
        assert_eq!(strict_egress.mode, crate::net::EgressMode::PublicOnly);
        assert!(!strict_egress.allows_ipv4(std::net::Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!strict_egress.allows_ipv4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert!(strict_egress.allows_ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert!(build_hotplug_policy(&strict_cfg).strict_isolation);

        // Standard isolation defaults egress to standard and leaves strict GPU isolation off.
        let std_cfg = parse_args(["kido-vmm", "--kernel", "/tmp/k"].into_iter().map(String::from))
            .unwrap();
        assert_eq!(
            resolve_egress_policy_with_env(&std_cfg, None, false)
                .unwrap()
                .mode,
            crate::net::EgressMode::Standard
        );
        assert!(!build_hotplug_policy(&std_cfg).strict_isolation);

        // Private allow= CIDR without explicit internal= fails closed under strict isolation.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "strict",
                "--net-egress",
                "public-only,allow=10.50.0.0/16",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // Explicit --net-egress with matching internal= authorizes the private subnet.
        let override_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "strict",
                "--net-egress",
                "public-only,allow=10.50.0.0/16,internal=10.50.0.0/16",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let override_egress = resolve_egress_policy_with_env(&override_cfg, None, false).unwrap();
        assert_eq!(override_egress.mode, crate::net::EgressMode::PublicOnly);
        assert!(override_egress.allows_ipv4(std::net::Ipv4Addr::new(10, 50, 1, 2)));
        assert!(!override_egress.allows_ipv4(std::net::Ipv4Addr::new(10, 51, 1, 2)));

        // Malformed --net-egress, --restrict conflicts, and strict slot-wait with standard egress fail closed.
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--net-egress", "bogus"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--restrict",
                "--net-egress",
                "public-only",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--isolation",
                "strict",
                "--net-egress",
                "standard",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());

        // Strict slot rejects downgrade to standard egress (via claim OR ambient KIDO_NET_EGRESS=standard).
        let mut strict_slot = parse_args(
            ["kido-vmm", "--slot-wait", "3", "--isolation", "strict"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        let downgrade = crate::slot::parse_slot_claim(
            "CLAIM\nnet_egress=standard\nEND\n",
            1024,
        )
        .unwrap();
        assert!(apply_slot_claim_with_env(&mut strict_slot, downgrade, None, false).is_err());

        let ambient_downgrade = crate::slot::parse_slot_claim("CLAIM\nEND\n", 1024).unwrap();
        assert!(
            apply_slot_claim_with_env(&mut strict_slot, ambient_downgrade, Some("standard"), false)
                .is_err()
        );

        let conflict = crate::slot::parse_slot_claim(
            "CLAIM\nrestrict=1\nnet_egress=public-only\nEND\n",
            1024,
        )
        .unwrap();
        assert!(apply_slot_claim_with_env(&mut strict_slot, conflict, None, false).is_err());

        let narrow = crate::slot::parse_slot_claim(
            "CLAIM\nnet_egress=allowlist,allow=1.1.1.1/32\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env(&mut strict_slot, narrow, None, false).unwrap();
        let slot_egress = resolve_egress_policy_with_env(&strict_slot, None, false).unwrap();
        assert_eq!(slot_egress.mode, crate::net::EgressMode::Allowlist);
        assert!(slot_egress.allows_ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!slot_egress.allows_ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)));

        // Upgrading a standard slot with cfg.net_egress=standard to strict clears standard egress.
        let mut std_slot = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--net-egress",
                "standard",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let strict_upgrade = crate::slot::parse_slot_claim("CLAIM\nisolation=strict\nEND\n", 1024).unwrap();
        apply_slot_claim_with_env(&mut std_slot, strict_upgrade, None, false).unwrap();
        assert_eq!(std_slot.net_egress, None);
        assert_eq!(
            resolve_egress_policy_with_env(&std_slot, None, false)
                .unwrap()
                .mode,
            crate::net::EgressMode::PublicOnly
        );
    }

    #[test]
    fn parse_args_and_slot_claim_tenant_isolation_and_core_sched_share() {
        // --isolation=tenant defaults egress to PublicOnly and enables strict GPU hotplug policy.
        let tenant_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "tenant",
                "--core-sched-share-pid",
                "4242",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(tenant_cfg.isolation, IsolationProfile::Tenant);
        assert_eq!(tenant_cfg.core_sched_share_pid, Some(4242));
        assert_eq!(
            resolve_egress_policy_with_env(&tenant_cfg, None, false)
                .unwrap()
                .mode,
            crate::net::EgressMode::PublicOnly
        );
        assert!(build_hotplug_policy(&tenant_cfg).strict_isolation);

        // --core-sched-share-pid 0 explicitly creates a fresh cookie (None).
        let tenant_zero = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "tenant",
                "--core-sched-share-pid",
                "0",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(tenant_zero.core_sched_share_pid, None);

        // --core-sched-share-pid is forbidden in strict, standard, out-of-range, and --slot-wait modes.
        for bad in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--isolation", "strict", "--core-sched-share-pid", "4242"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--isolation", "standard", "--core-sched-share-pid", "4242"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--isolation", "tenant", "--core-sched-share-pid", "3000000000"],
            vec!["kido-vmm", "--slot-wait", "3", "--isolation", "tenant", "--core-sched-share-pid", "4242"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--isolation", "strict", "--isolation", "tenant"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--isolation", "tenant", "--isolation", "standard"],
            vec!["kido-vmm", "--slot-wait", "3", "--isolation", "tenant", "--net-egress", "standard"],
        ] {
            assert!(
                parse_args(bad.iter().copied().map(String::from)).is_err(),
                "expected parse_args error for {bad:?}"
            );
        }

        // Tenant slot-wait enforces monotonic isolation, fail-closed egress, and core_sched_share_pid rules.
        let mut tenant_slot = parse_args(
            ["kido-vmm", "--slot-wait", "3", "--isolation", "tenant"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        let std_downgrade =
            crate::slot::parse_slot_claim("CLAIM\nisolation=standard\nEND\n", 1024).unwrap();
        assert!(apply_slot_claim_with_env(&mut tenant_slot, std_downgrade, None, false).is_err());

        let egress_downgrade = crate::slot::parse_slot_claim(
            "CLAIM\nisolation=tenant\nnet_egress=standard\nEND\n",
            1024,
        )
        .unwrap();
        assert!(
            apply_slot_claim_with_env(&mut tenant_slot, egress_downgrade, None, false).is_err()
        );

        let strict_with_share = crate::slot::parse_slot_claim(
            "CLAIM\nisolation=strict\ncore_sched_share_pid=9999\nEND\n",
            1024,
        )
        .unwrap();
        assert!(
            apply_slot_claim_with_env(&mut tenant_slot, strict_with_share, None, false).is_err()
        );

        let tenant_share = crate::slot::parse_slot_claim(
            "CLAIM\nisolation=tenant\ncore_sched_share_pid=9999\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env(&mut tenant_slot, tenant_share, None, false).unwrap();
        assert_eq!(tenant_slot.isolation, IsolationProfile::Tenant);
        assert_eq!(tenant_slot.core_sched_share_pid, Some(9999));
        assert_eq!(
            resolve_egress_policy_with_env(&tenant_slot, None, false)
                .unwrap()
                .mode,
            crate::net::EgressMode::PublicOnly
        );

        // Upgrading a standard slot with net_egress=standard to tenant clears standard egress.
        let mut std_slot = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--net-egress",
                "standard",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let to_tenant = crate::slot::parse_slot_claim(
            "CLAIM\nisolation=tenant\ncore_sched_share_pid=5555\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env(&mut std_slot, to_tenant, None, false).unwrap();
        assert_eq!(std_slot.isolation, IsolationProfile::Tenant);
        assert_eq!(std_slot.core_sched_share_pid, Some(5555));
        assert_eq!(std_slot.net_egress, None);
        assert_eq!(
            resolve_egress_policy_with_env(&std_slot, None, false)
                .unwrap()
                .mode,
            crate::net::EgressMode::PublicOnly
        );
    }

    #[test]
    fn cold_boot_restore_and_slot_claim_enforce_egress_isolation_parity() {
        // Cold --kernel and --restore reject standard egress and unauthorized private allow= CIDRs
        // under both tenant and strict isolation, matching --slot-wait fail-closed rules.
        for mode_args in [
            vec!["--kernel", "/tmp/k"],
            vec!["--restore", "/tmp/snap"],
            vec!["--slot-wait", "3"],
        ] {
            for iso in ["tenant", "strict"] {
                for bad_egress in [
                    "standard",
                    "default",
                    "unrestricted",
                    "public-only,allow=10.0.0.0/8",
                    "public-only,allow=192.168.1.0/24",
                    "allowlist,allow=169.254.169.254/32",
                    "allowlist,allow=127.0.0.1/32",
                    "allowlist,allow=100.64.0.0/10",
                    "allowlist,allow=0.0.0.0/0",
                    "public-only,allow=fc00::/7",
                    "public-only,allow=10.0.2.0/24,internal=10.0.2.0/24",
                ] {
                    let mut argv = vec!["kido-vmm".to_string()];
                    argv.extend(mode_args.iter().map(|s| s.to_string()));
                    argv.extend([
                        "--isolation".to_string(),
                        iso.to_string(),
                        "--net-egress".to_string(),
                        bad_egress.to_string(),
                    ]);
                    assert!(
                        parse_args(argv).is_err(),
                        "expected {mode_args:?} --isolation {iso} --net-egress {bad_egress} to fail closed"
                    );
                }

                // Omitted --net-egress defaults to PublicOnly and rejects ambient KIDO_NET_EGRESS=standard.
                let mut default_argv = vec!["kido-vmm".to_string()];
                default_argv.extend(mode_args.iter().map(|s| s.to_string()));
                default_argv.extend(["--isolation".to_string(), iso.to_string()]);
                let cfg = parse_args(default_argv).unwrap();
                assert_eq!(
                    resolve_egress_policy_with_env(&cfg, None, false)
                        .unwrap()
                        .mode,
                    crate::net::EgressMode::PublicOnly
                );
                assert!(resolve_egress_policy_with_env(&cfg, Some("standard"), false).is_err());
                assert!(
                    resolve_egress_policy_with_env(
                        &cfg,
                        Some("public-only,allow=10.20.0.0/16"),
                        false
                    )
                    .is_err()
                );

                // Pure public allowlist and explicit internal-authorized private allow pass.
                for good_egress in [
                    "public-only",
                    "none",
                    "allowlist,allow=93.184.216.0/24",
                    "public-only,allow=10.50.0.0/16,internal=10.50.0.0/16",
                ] {
                    let mut ok_argv = vec!["kido-vmm".to_string()];
                    ok_argv.extend(mode_args.iter().map(|s| s.to_string()));
                    ok_argv.extend([
                        "--isolation".to_string(),
                        iso.to_string(),
                        "--net-egress".to_string(),
                        good_egress.to_string(),
                    ]);
                    let ok_cfg = parse_args(ok_argv).unwrap_or_else(|e| {
                        panic!("expected {mode_args:?} --isolation {iso} --net-egress {good_egress} to pass: {e}")
                    });
                    assert!(resolve_egress_policy_with_env(&ok_cfg, None, false).is_ok());
                }
            }

            // Standard isolation continues to permit standard mode and un-marked private allow=.
            let mut std_argv = vec!["kido-vmm".to_string()];
            std_argv.extend(mode_args.iter().map(|s| s.to_string()));
            std_argv.extend([
                "--isolation".to_string(),
                "standard".to_string(),
                "--net-egress".to_string(),
                "standard".to_string(),
            ]);
            let std_cfg = parse_args(std_argv).unwrap();
            assert_eq!(
                resolve_egress_policy_with_env(&std_cfg, None, false)
                    .unwrap()
                    .mode,
                crate::net::EgressMode::Standard
            );
            // Ambient KIDO_ISOLATION=strict/tenant still rejects standard egress.
            assert!(resolve_egress_policy_with_env(&std_cfg, None, true).is_err());
        }

        // Upgrading a standard slot to tenant/strict rejects explicit net_egress=standard,
        // ambient KIDO_NET_EGRESS=standard, and unauthorized private allow= CIDRs in claim.
        for target_iso in ["tenant", "strict"] {
            for bad_claim in [
                format!("CLAIM\nisolation={target_iso}\nnet_egress=standard\nEND\n"),
                format!("CLAIM\nisolation={target_iso}\nnet_egress=public-only,allow=10.0.0.0/8\nEND\n"),
                format!("CLAIM\nisolation={target_iso}\nnet_egress=allowlist,allow=169.254.169.254/32\nEND\n"),
            ] {
                let mut std_slot = parse_args(
                    ["kido-vmm", "--slot-wait", "3"]
                        .into_iter()
                        .map(String::from),
                )
                .unwrap();
                let claim = crate::slot::parse_slot_claim(&bad_claim, 1024).unwrap();
                assert!(
                    apply_slot_claim_with_env(&mut std_slot, claim, None, false).is_err(),
                    "expected upgrade claim '{bad_claim}' to fail closed"
                );
            }

            let mut std_slot_env = parse_args(
                ["kido-vmm", "--slot-wait", "3"]
                    .into_iter()
                    .map(String::from),
            )
            .unwrap();
            let env_claim = crate::slot::parse_slot_claim(
                &format!("CLAIM\nisolation={target_iso}\nEND\n"),
                1024,
            )
            .unwrap();
            assert!(
                apply_slot_claim_with_env(&mut std_slot_env, env_claim, Some("standard"), false)
                    .is_err(),
                "expected upgrade to {target_iso} under ambient KIDO_NET_EGRESS=standard to fail"
            );

            // Explicit internal-authorized private allow= succeeds on hardened slot claim.
            let mut std_slot_ok = parse_args(
                ["kido-vmm", "--slot-wait", "3"]
                    .into_iter()
                    .map(String::from),
            )
            .unwrap();
            let ok_claim = crate::slot::parse_slot_claim(
                &format!(
                    "CLAIM\nisolation={target_iso}\nnet_egress=public-only,allow=10.50.0.0/16,internal=10.50.0.0/16\nEND\n"
                ),
                1024,
            )
            .unwrap();
            apply_slot_claim_with_env(&mut std_slot_ok, ok_claim, None, false).unwrap();
            let pol = resolve_egress_policy_with_env(&std_slot_ok, None, false).unwrap();
            assert_eq!(pol.mode, crate::net::EgressMode::PublicOnly);
            assert!(pol.allows_ipv4(std::net::Ipv4Addr::new(10, 50, 1, 1)));
        }

        // Hardened CLI accepts unix: agent forward and allow-domain= + bandwidth + deny-port=.
        let cli_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "strict",
                "--forward",
                "unix:/tmp/kido-cli-agent.sock:1023",
                "--net-egress",
                "allowlist,allow-domain=pypi.org,allow-domain=*.github.com,max-egress-bps=250000000,max-ingress-bps=100000000,max-egress-bytes=536870912000,deny-port=25,deny-port=465,deny-port=587",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(cli_cfg.forwards.len(), 1);
        assert_eq!(cli_cfg.forwards[0].proto, crate::net::ForwardProto::Unix);
        assert_eq!(cli_cfg.forwards[0].guest_port, 1023);
        let cli_pol = resolve_egress_policy_with_env(&cli_cfg, None, false).unwrap();
        assert!(cli_pol.matches_allow_domain("pypi.org"));
        assert!(cli_pol.matches_allow_domain("api.github.com"));
        assert_eq!(cli_pol.max_egress_bps, 250_000_000);
        assert!(cli_pol.is_port_denied(25));
    }

    #[test]
    fn cli_vsock_cid_flag_validation_and_slot_wait_rejection() {
        let omitted = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(omitted.vsock_cid, None);

        let valid = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--vsock-cid", "17"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(valid.vsock_cid, Some(17));

        for bad in ["0", "1", "2", "4294967295", "abc"] {
            assert!(
                parse_args(
                    ["kido-vmm", "--kernel", "/tmp/k", "--vsock-cid", bad]
                        .into_iter()
                        .map(String::from),
                )
                .is_err(),
                "--vsock-cid {bad} must be rejected"
            );
        }

        // Pre-warmed slot wait rejects --vsock-cid at boot (must come from slot claim).
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--vsock-cid", "5"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn collect_vmm_landlock_policy_allows_vm_dirs_and_rejects_broad_or_sibling_roots() {
        let base = std::env::temp_dir().join(format!(
            "kido-vmm-ll-collect-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let work_dir = base.join("tenants/t1/sandboxes/sb1");
        let snap_dir = base.join("tenants/t1/snapshots");
        let arena_dir = base.join("tenants/t1/arenas/a1");
        let sibling_sock_dir = base.join("socks");
        let sibling_tenant = base.join("tenants/t2");
        let watch_dir = base.join("tenants/t1/watch");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::create_dir_all(&arena_dir).unwrap();
        std::fs::create_dir_all(&sibling_sock_dir).unwrap();
        std::fs::create_dir_all(&sibling_tenant).unwrap();
        std::fs::create_dir_all(&watch_dir).unwrap();

        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                work_dir.join("vmm.state").to_str().unwrap(),
                "--console-log",
                work_dir.join("console.log").to_str().unwrap(),
                "--control-sock",
                sibling_sock_dir.join("v1.s").to_str().unwrap(),
                "--disk-cow3-arena",
                arena_dir.to_str().unwrap(),
                "--disk-base",
                arena_dir.join("base.img").to_str().unwrap(),
                "--landlock-rw",
                snap_dir.to_str().unwrap(),
                "--landlock-rw",
                "/tmp",
                "--landlock-rw",
                "/",
                "--watch",
                watch_dir.to_str().unwrap(),
                "--watch",
                "/tmp",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        let pol = collect_vmm_landlock_policy(&cfg);
        assert!(pol.rw_paths.contains(&work_dir));
        assert!(pol.rw_paths.contains(&arena_dir));
        assert!(pol.rw_paths.contains(&snap_dir));
        assert!(pol.ro_paths.contains(&watch_dir));
        assert!(!pol.rw_paths.contains(&watch_dir));
        assert!(!pol.ro_paths.contains(&PathBuf::from("/tmp")));
        assert!(
            !pol.rw_paths.contains(&sibling_sock_dir),
            "shared control sock dir must not be granted to Landlock"
        );
        assert!(!pol.rw_paths.contains(&sibling_tenant));
        assert!(!pol.rw_paths.contains(&PathBuf::from("/")));
        assert!(!pol.rw_paths.contains(&PathBuf::from("/tmp")));
        assert!(!pol.no_host_net);

        let cfg_no_net = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--no-host-net"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(collect_vmm_landlock_policy(&cfg_no_net).no_host_net);

        // Relative --landlock-rw paths are rejected by CLI parser.
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--landlock-rw", "rel/dir"]
                .into_iter()
                .map(String::from),
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_vmm_landlock_policy_auto_grants_snapshots_for_containers_and_sandboxes() {
        let base = std::env::temp_dir().join(format!(
            "kido-vmm-ll-auto-snap-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);

        // 1. Standard CLI layout: <home>/containers/<id>/ with missing snapshots/ dir.
        let cli_root = base.join("cli-home");
        let cli_ctr = cli_root.join("containers/c1");
        let cli_sibling = cli_root.join("containers/c2");
        let cli_snaps = cli_root.join("snapshots");
        let cli_images = cli_root.join("images");
        std::fs::create_dir_all(&cli_ctr).unwrap();
        std::fs::create_dir_all(&cli_sibling).unwrap();
        std::fs::create_dir_all(&cli_images).unwrap();
        assert!(!cli_snaps.exists());

        let cfg_missing = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                cli_ctr.join("vmm.state").to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let pol_missing = collect_vmm_landlock_policy(&cfg_missing);
        assert!(pol_missing.rw_paths.contains(&cli_ctr));
        assert!(
            pol_missing.rw_paths.contains(&cli_snaps),
            "containers layout must auto-grant snapshots/ even before dir exists"
        );
        assert!(!pol_missing.rw_paths.contains(&cli_root));
        assert!(!pol_missing.rw_paths.contains(&cli_root.join("containers")));
        assert!(!pol_missing.rw_paths.contains(&cli_sibling));
        assert!(!pol_missing.rw_paths.contains(&cli_images));

        // Existing snapshots/ dir on containers layout still grants only work_dir + snapshots/.
        std::fs::create_dir_all(&cli_snaps).unwrap();
        std::fs::create_dir_all(cli_root.join("migrations")).unwrap();
        let pol_existing = collect_vmm_landlock_policy(&cfg_missing);
        assert!(pol_existing.rw_paths.contains(&cli_snaps));
        assert!(
            !pol_existing.rw_paths.contains(&cli_root.join("migrations")),
            "containers layout must not grant migrations/"
        );

        // 2. Tenant containers layout: <home>/tenants/t1/containers/c1/ grants only tenant t1 snapshots.
        let t1_root = base.join("tenants/t1");
        let t1_ctr = t1_root.join("containers/c1");
        let t1_snaps = t1_root.join("snapshots");
        let t2_snaps = base.join("tenants/t2/snapshots");
        std::fs::create_dir_all(&t1_ctr).unwrap();
        std::fs::create_dir_all(&t2_snaps).unwrap();
        let cfg_tenant_ctr = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                t1_ctr.join("vmm.state").to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let pol_tenant_ctr = collect_vmm_landlock_policy(&cfg_tenant_ctr);
        assert!(pol_tenant_ctr.rw_paths.contains(&t1_ctr));
        assert!(pol_tenant_ctr.rw_paths.contains(&t1_snaps));
        assert!(!pol_tenant_ctr.rw_paths.contains(&t2_snaps));
        assert!(!pol_tenant_ctr.rw_paths.contains(&base.join("snapshots")));
        assert!(!pol_tenant_ctr.rw_paths.contains(&t1_root));

        // 3. Sandboxes layout: <root>/tenants/t3/sandboxes/sb1/ auto-grants snapshots (even missing),
        //    plus existing migrations/ and paused/sb1/, never sibling sandboxes or paused/sb2.
        let t3_root = base.join("tenants/t3");
        let sb1 = t3_root.join("sandboxes/sb1");
        let sb2 = t3_root.join("sandboxes/sb2");
        let t3_snaps = t3_root.join("snapshots");
        let t3_migrations = t3_root.join("migrations");
        let t3_paused1 = t3_root.join("paused/sb1");
        let t3_paused2 = t3_root.join("paused/sb2");
        std::fs::create_dir_all(&sb1).unwrap();
        std::fs::create_dir_all(&sb2).unwrap();
        std::fs::create_dir_all(&t3_migrations).unwrap();
        std::fs::create_dir_all(&t3_paused1).unwrap();
        std::fs::create_dir_all(&t3_paused2).unwrap();
        assert!(!t3_snaps.exists());

        let cfg_sb = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                sb1.join("vmm.state").to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let pol_sb = collect_vmm_landlock_policy(&cfg_sb);
        assert!(pol_sb.rw_paths.contains(&sb1));
        assert!(pol_sb.rw_paths.contains(&t3_snaps));
        assert!(pol_sb.rw_paths.contains(&t3_migrations));
        assert!(pol_sb.rw_paths.contains(&t3_paused1));
        assert!(!pol_sb.rw_paths.contains(&sb2));
        assert!(!pol_sb.rw_paths.contains(&t3_paused2));
        assert!(!pol_sb.rw_paths.contains(&t3_root));

        // 4. Unrelated parent dir name must not auto-grant sibling snapshots/.
        let other_root = base.join("other-home");
        let other_work = other_root.join("misc/w1");
        let other_snaps = other_root.join("snapshots");
        std::fs::create_dir_all(&other_work).unwrap();
        std::fs::create_dir_all(&other_snaps).unwrap();
        let cfg_other = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                other_work.join("vmm.state").to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let pol_other = collect_vmm_landlock_policy(&cfg_other);
        assert!(pol_other.rw_paths.contains(&other_work));
        assert!(!pol_other.rw_paths.contains(&other_snaps));

        // 5. Broad root (/tmp/containers/c1) must never auto-grant /tmp/snapshots.
        let cfg_broad = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--state-file",
                "/tmp/containers/c1/vmm.state",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let pol_broad = collect_vmm_landlock_policy(&cfg_broad);
        assert!(!pol_broad.rw_paths.contains(&PathBuf::from("/tmp/snapshots")));
        assert!(!pol_broad.rw_paths.contains(&PathBuf::from("/tmp")));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn arm64_metal_pci_slot_omitted_on_non_gpu_cold_boot() {
        // Non-GPU cold boot on >= 40-bit IPA must NOT attach a dormant VirtioMetal PCI device.
        assert!(!should_attach_metal_slot(None, false, false, 40).unwrap());
        assert!(!should_attach_metal_slot(None, false, false, 48).unwrap());
        assert!(!should_attach_metal_slot(None, false, false, 36).unwrap());

        // Explicit --gpu or --gpu-worker attaches on >= 40-bit IPA and rejects < 40-bit IPA.
        assert!(should_attach_metal_slot(None, true, false, 40).unwrap());
        assert!(should_attach_metal_slot(None, false, true, 48).unwrap());
        assert!(should_attach_metal_slot(None, true, false, 36).is_err());
        assert!(should_attach_metal_slot(None, false, true, 36).is_err());

        // Snapshot restore follows snapshot PCI layout strictly.
        assert!(should_attach_metal_slot(Some(true), false, false, 40).unwrap());
        assert!(should_attach_metal_slot(Some(true), false, false, 36).is_err());
        assert!(!should_attach_metal_slot(Some(false), false, false, 40).unwrap());
        assert!(should_attach_metal_slot(Some(false), true, false, 40).is_err());
    }

    #[test]
    fn cli_block_host_ipv4_control_fd_peer_cred_and_landlock_parent_dir() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;

        // 1. Repeatable --block-host-ipv4 deduplicates and rejects matching dns= before boot.
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "tenant",
                "--block-host-ipv4",
                "198.51.100.10",
                "--block-host-ipv4",
                "198.51.100.11",
                "--block-host-ipv4",
                "198.51.100.10",
                "--control-fd",
                "7",
                "--control-peer-pid",
                "1234",
                "--no-host-net",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            cfg.blocked_host_ipv4,
            vec![
                std::net::Ipv4Addr::new(198, 51, 100, 10),
                std::net::Ipv4Addr::new(198, 51, 100, 11),
            ]
        );
        assert_eq!(cfg.control_fd, Some(7));
        assert_eq!(cfg.control_peer_pid, Some(1234));
        assert!(cfg.no_host_net);
        let eg = resolve_egress_policy_with_env(&cfg, None, false).unwrap();
        assert!(
            eg.denies_all(),
            "--no-host-net must force EgressMode::None across platforms"
        );
        assert!(!eg.allows_ipv4(std::net::Ipv4Addr::new(198, 51, 100, 10)));
        assert!(!eg.allows_ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)));

        // --no-host-net allows --net-egress=none and rejects active --net-egress modes.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--no-host-net",
                "--net-egress",
                "none",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_ok());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--no-host-net",
                "--net-egress",
                "public-only",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // --no-host-net slot rejects slot claim requesting active net_egress.
        let mut no_net_slot = parse_args(
            ["kido-vmm", "--slot-wait", "3", "--no-host-net"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        let active_claim =
            crate::slot::parse_slot_claim("CLAIM\nnet_egress=public-only\nEND\n", 1024).unwrap();
        assert!(apply_slot_claim_with_env(&mut no_net_slot, active_claim, None, false).is_err());

        // --block-host-ipv4 without --no-host-net blocks listed IP while keeping public IPs open.
        let net_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "tenant",
                "--block-host-ipv4",
                "198.51.100.10",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let net_eg = resolve_egress_policy_with_env(&net_cfg, None, false).unwrap();
        assert!(!net_eg.allows_ipv4(std::net::Ipv4Addr::new(198, 51, 100, 10)));
        assert!(net_eg.allows_ipv4(std::net::Ipv4Addr::new(1, 1, 1, 1)));

        // --block-host-ipv4 rejects unspecified 0.0.0.0 instead of silently ignoring it.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--block-host-ipv4",
                "0.0.0.0",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // resolve_control_peer_pid fails closed in hardened mode when ppid <= 1 and control.sock is used.
        assert!(resolve_control_peer_pid_with_ppid(None, 1, true, true).is_err());
        assert!(resolve_control_peer_pid_with_ppid(None, 0, true, true).is_err());
        assert_eq!(
            resolve_control_peer_pid_with_ppid(Some(42), 1, true, true).unwrap(),
            Some(42)
        );
        assert_eq!(
            resolve_control_peer_pid_with_ppid(Some(42), 2222, false, true).unwrap(),
            Some(42)
        );
        assert_eq!(
            resolve_control_peer_pid_with_ppid(None, 1, true, false).unwrap(),
            None
        );
        assert_eq!(
            resolve_control_peer_pid_with_ppid(None, 1, false, true).unwrap(),
            None
        );
        assert_eq!(
            resolve_control_peer_pid_with_ppid(None, 2222, false, true).unwrap(),
            None
        );
        assert_eq!(
            resolve_control_peer_pid_with_ppid(None, 2222, true, true).unwrap(),
            Some(2222)
        );

        // dns= pointing to a --block-host-ipv4 address fails closed at parse_args.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--isolation",
                "tenant",
                "--block-host-ipv4",
                "198.51.100.10",
                "--net-egress",
                "public-only,dns=198.51.100.10",
            ]
            .into_iter()
            .map(String::from),
        )
        .is_err());

        // 2. --control-fd validation: rejects < 3, duplicate, and FD collisions.
        for bad_args in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--control-fd", "2"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--control-fd", "0"],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--control-fd",
                "5",
                "--control-fd",
                "6",
            ],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--control-fd",
                "5",
                "--ready-fd",
                "5",
            ],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--control-peer-pid", "0"],
        ] {
            assert!(
                parse_args(bad_args.iter().map(|s| s.to_string())).is_err(),
                "expected invalid CLI args to fail: {bad_args:?}"
            );
        }

        // 3. take_control_fd_stream + ControlFdChannel roundtrip over real AF_UNIX socketpair,
        //    plus check_control_peer_cred matching vs mismatched PID.
        let (mut peer, vmm_end) = UnixStream::pair().unwrap();
        let own_pid = unsafe { libc::getpid() };
        assert!(check_control_peer_cred(&vmm_end, Some(own_pid)));
        assert!(!check_control_peer_cred(
            &vmm_end,
            Some(own_pid.wrapping_add(1))
        ));
        let raw_fd = vmm_end.into_raw_fd();
        let taken = take_control_fd_stream(raw_fd).unwrap();
        let mut ch = ControlFdChannel::new(taken);

        peer.write_all(b"PING\nSTATUS\n").unwrap();
        let (lines, eof) = ch.drain_lines();
        assert!(!eof);
        assert_eq!(lines.len(), 2);
        assert!(matches!(&lines[0], ControlFdLine::Command(s) if s == "PING\n"));
        assert!(matches!(&lines[1], ControlFdLine::Command(s) if s == "STATUS\n"));
        assert!(ch.write_reply(b"PONG\n", Duration::from_secs(1)));
        let mut got = [0u8; 5];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"PONG\n");

        drop(peer);
        let (_, eof2) = ch.drain_lines();
        assert!(eof2);

        // 4. is_safe_landlock_dir rejects parent traversal segments.
        assert!(!is_safe_landlock_dir(Path::new("/var/lib/../etc")));
        assert!(!is_safe_landlock_dir(Path::new("relative/path")));
        assert!(is_safe_landlock_dir(Path::new("/var/lib/kido/vm1")));
    }

    #[test]
    fn parse_args_virtionpu_flags_and_validation() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--npu",
                "--npu-memory",
                "256",
                "--npu-worker",
                "/usr/local/libexec/kido/kido-npu-worker",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert!(cfg.npu);
        assert_eq!(cfg.npu_memory_mib, 256);
        assert_eq!(
            cfg.npu_worker,
            Some(PathBuf::from("/usr/local/libexec/kido/kido-npu-worker"))
        );

        // Default SHM size is DEFAULT_NPU_SHM_MIB (128 MiB).
        let def_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/Image", "--npu"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(def_cfg.npu_memory_mib, DEFAULT_NPU_SHM_MIB);

        // Dependent flags and invalid ranges fail closed.
        for bad in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--npu-memory", "128"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--npu-worker", "/bin/true"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--npu", "--npu-memory", "16"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--npu", "--npu-memory", "99999"],
            vec!["kido-vmm", "--restore", "/tmp/snap", "--npu"],
            vec!["kido-vmm", "--slot-wait", "5", "--npu"],
        ] {
            assert!(
                parse_args(bad.iter().map(|s| s.to_string())).is_err(),
                "expected invalid NPU args to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_args_web_display_flags_and_validation() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "127.0.0.1:8080",
                "--web-display-token",
                "tok-abc-123",
                "--web-display-size",
                "1920x1080",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(
            cfg.web_display,
            Some("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(cfg.web_display_token.as_deref(), Some("tok-abc-123"));
        assert_eq!(cfg.web_display_size, (1920, 1080));

        // Bare port defaults to 127.0.0.1; auto token generates 32 hex chars.
        let bare = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "8089",
                "--web-display-token",
                "auto",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(bare.web_display, Some("127.0.0.1:8089".parse().unwrap()));
        assert_eq!(bare.web_display_token.as_ref().map(String::len), Some(32));
        assert_eq!(bare.web_display_size, (1280, 720));

        for bad in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--web-display", "127.0.0.1:8080"],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--gpu-mode",
                "compute",
                "--web-display",
                "127.0.0.1:8080",
            ],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--web-display-token",
                "abc",
            ],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--web-display-size",
                "1280x720",
            ],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--web-display",
                "127.0.0.1:8080",
                "--web-display-size",
                "16x16",
            ],
        ] {
            assert!(
                parse_args(bad.iter().map(|s| s.to_string())).is_err(),
                "expected invalid web-display args to fail: {bad:?}"
            );
        }
    }
    #[test]
    fn parse_input_evdev_flags() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--input-evdev",
                "auto",
                "--input-evdev",
                "/dev/input/event0",
                "--input-evdev-grab",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(cfg.input_evdev.len(), 2);
        assert_eq!(cfg.input_evdev[0], EvdevSpec::Auto);
        assert_eq!(
            cfg.input_evdev[1],
            EvdevSpec::Path(PathBuf::from("/dev/input/event0"))
        );
        assert!(cfg.input_evdev_grab);

        for bad in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--input-evdev-grab"],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--input-evdev", "relative"],
        ] {
            assert!(
                parse_args(bad.iter().map(|s| s.to_string())).is_err(),
                "expected invalid evdev args to fail: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_kms_display_flags_and_validation() {
        let cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--kms-display",
                "/dev/dri/card4:DP-4:1920x1080@120",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(
            cfg.kms_display.as_deref(),
            Some("/dev/dri/card4:DP-4:1920x1080@120")
        );

        let auto = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--gpu", "--kms-display", "auto"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(auto.kms_display.as_deref(), Some("auto"));

        for bad in [
            vec!["kido-vmm", "--kernel", "/tmp/k", "--kms-display", "auto"],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--gpu-mode",
                "compute",
                "--kms-display",
                "auto",
            ],
            vec!["kido-vmm", "--kernel", "/tmp/k", "--gpu", "--kms-display", ""],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--kms-display",
                "/dev/dri/../card0",
            ],
        ] {
            assert!(
                parse_args(bad.iter().map(|s| s.to_string())).is_err(),
                "expected invalid kms-display args to fail: {bad:?}"
            );
        }
    }
}
