use std::fs;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::memory::{
    default_slot_max_ram_mib, probe_max_ram_bytes, ThpPolicy, ENV_THP_POLICY, MIN_RAM_SIZE,
};
use crate::net::{
    parse_forward, parse_mac, validate_net_unix_path, ForwardSpec, DEFAULT_GUEST_MAC,
};
use crate::notify::validate_notify_fd;
use crate::pl011::DEFAULT_CONSOLE_MAX_BYTES;
use crate::snapshot::MAX_SNAP_VCPUS;
use crate::usb::UsbPassthroughSpec;
use crate::virtio::blk::{BlkWorkerConfig, DiskSyncMode, ENV_BLK_WORKERS};
use crate::virtio::cow::{
    parse_byte_size, DiskMode, IsolationProfile, DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET,
    MAX_COW_CHAIN_DEPTH,
};
use crate::virtio::cow3::{Cow3ConfigPatch, Cow3Profile};
use crate::virtio::fs::{parse_share_spec, ShareConfig};
use crate::virtio::input::evdev::EvdevSpec;
use crate::virtio::metal::{
    parse_gpu_backend_spec, parse_gpu_bar_size, parse_metal_api_level, GpuFamily, GpuMode,
    GpuProfile, HotplugPolicy, DEFAULT_LINUX_GPU_MIB, DEFAULT_MAX_GPU_SLOTS, MAX_GPU_MIB,
    MIN_GPU_MIB,
};
use crate::virtio::npu::{DEFAULT_NPU_SHM_MIB, MAX_NPU_SHM_MIB, MIN_NPU_SHM_MIB};
use crate::virtio::sound::{AudioBackendMode, AudioMode, IpcAudioConfig, MicPolicy};
use crate::web_display;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum IpaGranule {
    #[default]
    Auto,
    Granule4K,
    Granule16K,
}

impl IpaGranule {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "4k" | "4kb" | "4096" => Ok(Self::Granule4K),
            "16k" | "16kb" | "16384" => Ok(Self::Granule16K),
            _ => Err(format!(
                "invalid --ipa-granule '{raw}' (expected 4k|16k|auto)"
            )),
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Granule4K => "4k",
            Self::Granule16K => "16k",
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn granule_bytes(self) -> Option<u64> {
        match self {
            Self::Auto => None,
            Self::Granule4K => Some(4096),
            Self::Granule16K => Some(16384),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DiskSpec {
    pub(crate) path: PathBuf,
    pub(crate) read_only: bool,
}

/// Cold-boot configuration for single-node Apple `vma2` macOS guests.
#[derive(Debug, Clone, Default)]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) struct Vma2CliConfig {
    pub(crate) enabled: bool,
    pub(crate) devicetree: Option<PathBuf>,
    pub(crate) trustcaches: Vec<PathBuf>,
    pub(crate) ramdisk: Option<PathBuf>,
    pub(crate) patch: bool,
    pub(crate) full_os: bool,
    pub(crate) isa_compat: Option<bool>,
    pub(crate) el1_shim: Option<PathBuf>,
    pub(crate) sip: Option<u64>,
    pub(crate) guest_profile: crate::vma2::adt::Vma2GuestProfile,
    pub(crate) boot_uuid: Option<String>,
    pub(crate) preboot_uuid: Option<String>,
    pub(crate) os_version: Option<String>,
    pub(crate) auxkc: Option<PathBuf>,
    pub(crate) nvram: Option<PathBuf>,
    pub(crate) verbose: bool,
    pub(crate) host_overrides: crate::vma2::host_info::Vma2HostOverrides,
}

#[derive(Default)]
struct Vma2CliDraft {
    enabled: bool,
    devicetree: Option<PathBuf>,
    trustcaches: Vec<PathBuf>,
    ramdisk: Option<PathBuf>,
    patch: Option<bool>,
    full_os: bool,
    isa_compat: Option<bool>,
    el1_shim: Option<PathBuf>,
    sip: Option<u64>,
    guest_profile: Option<crate::vma2::adt::Vma2GuestProfile>,
    boot_uuid: Option<String>,
    preboot_uuid: Option<String>,
    os_version: Option<String>,
    auxkc: Option<PathBuf>,
    nvram: Option<PathBuf>,
    verbose: bool,
    host_overrides: crate::vma2::host_info::Vma2HostOverrides,
}

impl Vma2CliDraft {
    fn has_cold_boot_opts(&self) -> bool {
        self.devicetree.is_some()
            || !self.trustcaches.is_empty()
            || self.ramdisk.is_some()
            || self.patch.is_some()
            || self.full_os
            || self.isa_compat.is_some()
            || self.el1_shim.is_some()
            || self.sip.is_some()
            || self.guest_profile.is_some()
            || self.boot_uuid.is_some()
            || self.preboot_uuid.is_some()
            || self.os_version.is_some()
            || self.auxkc.is_some()
            || self.nvram.is_some()
            || self.verbose
            || self.host_overrides.chip_name.is_some()
            || self.host_overrides.product_name.is_some()
            || self.host_overrides.dram_type.is_some()
            || self.host_overrides.dram_vendor.is_some()
            || self.host_overrides.display_name.is_some()
    }

    fn apply_display_hints(
        &mut self,
        kms_display: &mut Option<String>,
        explicit_web_size: Option<(u32, u32)>,
        explicit_wayland_size: Option<(u32, u32)>,
        display_scale: Option<u32>,
        display_refresh: Option<u32>,
    ) -> Result<(), String> {
        if let Some(ref mut kms_spec) = kms_display {
            let hints = crate::vma2::host_info::parse_kms_display_hints(kms_spec);
            self.host_overrides.use_drm_edid_mode = true;
            self.host_overrides.kms_card_hint = hints.card;
            self.host_overrides.kms_connector_hint = hints.connector;
            if let (Some(w), Some(h)) = (hints.width, hints.height) {
                self.host_overrides.display_preferred_w = Some(w);
                self.host_overrides.display_preferred_h = Some(h);
            }
            if let Some(hz) = display_refresh {
                match (
                    hints.width.is_some() && hints.height.is_some(),
                    hints.refresh_hz,
                ) {
                    (true, Some(kms_hz)) if kms_hz != hz => {
                        return Err(format!(
                            "--display-refresh {hz} conflicts with --kms-display refresh @{kms_hz}"
                        ));
                    }
                    (true, None) => {
                        let updated = format!("{kms_spec}@{hz}");
                        if updated.len() >= 160 {
                            return Err(format!(
                                "--kms-display spec too long after adding @{hz}"
                            ));
                        }
                        *kms_spec = updated;
                    }
                    (false, _) => {
                        return Err(
                            "--display-refresh with --kms-display requires explicit WxH in --kms-display (e.g. card0:DP-1:3840x2160@120)"
                                .to_string(),
                        );
                    }
                    (true, Some(_)) => {}
                }
            }
            if let Some(hz) = hints.refresh_hz {
                self.host_overrides.display_preferred_refresh_mhz = Some(hz.saturating_mul(1000));
            }
            if let Some(tr) = hints.transport {
                self.host_overrides.display_transport = Some(tr);
            }
        }
        if let Some((w, h)) = explicit_web_size {
            if self.host_overrides.display_preferred_w.is_none() {
                self.host_overrides.display_preferred_w = Some(w);
                self.host_overrides.display_preferred_h = Some(h);
            }
        }
        if let Some((w, h)) = explicit_wayland_size {
            if self.host_overrides.display_preferred_w.is_none() {
                self.host_overrides.display_preferred_w = Some(w);
                self.host_overrides.display_preferred_h = Some(h);
            }
        }
        if let Some(sc) = display_scale {
            self.host_overrides.display_scale_120 =
                Some(sc * crate::vma2::host_info::KIDO_DISPLAY_SCALE_1X);
        }
        if let Some(hz) = display_refresh {
            self.host_overrides.display_preferred_refresh_mhz = Some(hz.saturating_mul(1000));
        }
        Ok(())
    }

    fn finalize(
        self,
        restore_active: bool,
        slot_wait_active: bool,
        wayland_enabled: bool,
        display_scale: Option<u32>,
        display_refresh: Option<u32>,
    ) -> Result<Vma2CliConfig, String> {
        let has_opts = self.has_cold_boot_opts();
        #[cfg(not(target_arch = "aarch64"))]
        if self.enabled || has_opts {
            return Err("--apple-vma2 is supported on ARM64 hosts only".to_string());
        }
        if self.enabled && (restore_active || slot_wait_active) {
            return Err(
                "--apple-vma2 supports cold single-node boot only in this build".to_string(),
            );
        }
        if restore_active && has_opts {
            return Err(
                "--devicetree/--trustcache/--ramdisk/--vma2-* cold-boot options cannot be combined with --restore"
                    .to_string(),
            );
        }
        if !self.enabled && has_opts {
            return Err(
                "--devicetree/--trustcache/--ramdisk/--vma2-* options require --apple-vma2"
                    .to_string(),
            );
        }
        if !self.enabled
            && !wayland_enabled
            && (display_scale.is_some() || display_refresh.is_some())
        {
            return Err(
                "--display-scale/--display-refresh require --apple-vma2 or --wayland-display/--display-ipc"
                    .to_string(),
            );
        }
        if self.enabled && self.devicetree.is_none() {
            return Err("--apple-vma2 requires --devicetree PATH".to_string());
        }
        let guest_profile = self
            .guest_profile
            .unwrap_or(crate::vma2::adt::Vma2GuestProfile::Stock);
        let patch = self.patch.unwrap_or(self.enabled);
        let sip = self.sip.or(match guest_profile {
            crate::vma2::adt::Vma2GuestProfile::DevFast => {
                Some(crate::vma2::adt::VMA2_DEV_FAST_SIP)
            }
            crate::vma2::adt::Vma2GuestProfile::Stock if self.full_os => {
                Some(crate::vma2::macho::VMA2_DEFAULT_FULL_OS_SIP)
            }
            crate::vma2::adt::Vma2GuestProfile::Stock => None,
        });
        Ok(Vma2CliConfig {
            enabled: self.enabled,
            devicetree: self.devicetree,
            trustcaches: self.trustcaches,
            ramdisk: self.ramdisk,
            patch,
            full_os: self.full_os,
            isa_compat: self.isa_compat,
            el1_shim: self.el1_shim,
            sip,
            guest_profile,
            boot_uuid: self.boot_uuid,
            preboot_uuid: self.preboot_uuid,
            os_version: self.os_version,
            auxkc: self.auxkc,
            nvram: self.nvram,
            verbose: self.verbose,
            host_overrides: self.host_overrides,
        })
    }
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
    pub(crate) tso: bool,
    pub(crate) ipa_granule: IpaGranule,
    pub(crate) boot_args: String,
    pub(crate) cmdline_file: Option<PathBuf>,
    pub(crate) console_log: Option<PathBuf>,
    pub(crate) console_max: u64,
    pub(crate) pin_cpus: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) gpu_pin_cpus: Option<String>,
    pub(crate) power_profile: crate::power_profile::PowerProfile,
    pub(crate) state_file: Option<PathBuf>,
    pub(crate) disk_sync: DiskSyncMode,
    pub(crate) disk_sync_explicit: bool,
    #[cfg_attr(
        not(any(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub(crate) blk_workers: BlkWorkerConfig,
    pub(crate) mac: [u8; 6],
    pub(crate) mac_explicit: bool,
    pub(crate) forwards: Vec<ForwardSpec>,
    pub(crate) restrict: bool,
    pub(crate) net_unix: Option<PathBuf>,
    pub(crate) net_egress: Option<String>,
    pub(crate) blocked_host_ipv4: Vec<std::net::Ipv4Addr>,
    pub(crate) no_host_net: bool,
    pub(crate) hugepages: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) thp: ThpPolicy,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) thp_explicit: bool,
    pub(crate) isolation: IsolationProfile,
    pub(crate) core_sched_share_pid: Option<u32>,
    pub(crate) vsock_cid: Option<u64>,
    pub(crate) landlock_rw: Vec<PathBuf>,
    pub(crate) landlock_ro: Vec<PathBuf>,
    pub(crate) gpu: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) no_guest_dmabuf: bool,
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
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) gpu_backend: String,
    #[allow(dead_code)]
    pub(crate) gpu_backend_explicit: bool,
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
    pub(crate) web_display_input_only: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) kms_display: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) seamless_sock: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) wayland_display: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) display_ipc: Option<PathBuf>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) wayland_output: Option<String>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) wayland_fullscreen: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) wayland_size: (u32, u32),
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) wayland_sink: Option<PathBuf>,
    #[allow(dead_code)]
    pub(crate) display_scale: Option<u32>,
    #[allow(dead_code)]
    pub(crate) display_refresh: Option<u32>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) input_evdev: Vec<EvdevSpec>,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) input_evdev_grab: bool,
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            all(target_os = "linux", target_arch = "x86_64"),
        )),
        allow(dead_code)
    )]
    pub(crate) audio: Option<AudioMode>,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) audio_ipc: Option<PathBuf>,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) audio_vm_id: Option<String>,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) audio_mic: MicPolicy,
    pub(crate) npu: bool,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) npu_memory_mib: usize,
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub(crate) npu_worker: Option<PathBuf>,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) usb_xhci: bool,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) usb_gamepad: bool,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) usb_passthrough: Vec<UsbPassthroughSpec>,
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) vma2: Vma2CliConfig,
}

impl CliConfig {
    /// Returns `true` when any USB xHCI feature (base controller, virtual gamepad, or host
    /// passthrough) is enabled on this VM configuration.
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            all(target_os = "linux", target_arch = "x86_64"),
        )),
        allow(dead_code)
    )]
    pub(crate) fn wants_usb_xhci(&self) -> bool {
        self.usb_xhci || self.usb_gamepad || !self.usb_passthrough.is_empty()
    }
}

/// Derives the default Linux GPU shared memory size in MiB proportionally from
/// guest RAM, optional probed host RAM, and BAR4 aperture (no artificial 1 GiB cap).
pub(crate) fn default_linux_gpu_mib_for(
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

pub(crate) fn usage() -> ! {
    eprintln!(
        "usage: kido-vmm (--kernel PATH [--initrd PATH] | --restore SNAPSHOT_DIR | --slot-wait FD | cow3 <subcommand> | migration <subcommand>) \
         [--disk PATH [--disk-base PATH] [--disk-layer PATH ...] [--cow-store DIR]] \
         [--disk-cow3-arena DIR [--disk-cow3-snap N] [--disk-cow3-tip-file PATH] [--disk-key-file PATH]] \
         [--disk-mode auto|ephemeral|persistent] [--disk-preset|--disk-profile balanced|large-blob|ephemeral] \
         [--disk-conf PATH] [--disk-opt KEY=VAL ...] [--disk-ram-budget SIZE] [--disk-quota SIZE] [--rm] \
         [--extra-disk PATH] [--extra-disk-ro PATH] \
         [--share NAME=DIR] [--share-ro NAME=DIR] [--notify-fd N --watch DIR ...] \
         [--memory MIB] [--max-ram-mib MIB] [--cpus N] [--tso] [--ipa-granule 4k|16k|auto] [--boot-args STR | --cmdline-file PATH] \
         [--console-log PATH | --console PATH] [--console-max BYTES] [--pin-cpus auto|all-pcores|none|LIST | --pin-pcores] [--gpu-pin-cpus LIST] [--power-profile auto|performance] \
         [--state-file PATH] [--control-sock PATH [--control-peer-pid PID] | --control-fd N] [--ready-fd N] [--disk-sync full|none] [--blk-workers auto|N] \
         [--mac AA:BB:CC:DD:EE:FF] [--forward tcp|udp:HOST_IP:HOST_PORT:[GUEST_IP:]GUEST_PORT | unix:HOST_SOCK:[GUEST_IP:]GUEST_PORT] \
         [--restrict | --net-unix PATH] [--net-egress SPEC] [--block-host-ipv4 IPV4 ...] [--no-host-net] [--hugepages] [--thp auto|always|never] [--isolation standard|tenant|strict] [--core-sched-share-pid PID] \
         [--vsock-cid CID] \
         [--gpu] [--no-guest-dmabuf] [--gpu-memory MIB] [--gpu-bar-size SIZE] [--gpu-max-slots N] \
         [--gpu-drain-timeout MS] [--gpu-worker PATH] [--gpu-backend SPEC] [--gpu-trace PATH] \
         [--gpu-mode auto|compute|graphics] [--gpu-min-metal 2|3|4] [--gpu-max-metal 2|3|4] \
         [--gpu-min-family FAMILY] [--gpu-max-family FAMILY] \
         [--web-display HOST:PORT] [--web-display-token TOKEN|auto|none] [--web-display-size WxH] \
         [--kms-display auto|CARD[:CONNECTOR[:WxH[@HZ]]]] \
         [--input-evdev PATH|auto ...] [--input-evdev-grab] \
         [--audio none|auto|null|ipc:SOCKET | --sound] [--audio-ipc PATH] [--audio-vm-id ID] [--audio-mic share|exclusive:TARGET|mute] \
         [--npu] [--npu-memory MIB] [--npu-worker PATH] \
         [--usb-xhci] [--usb-gamepad] [--usb-passthrough VID:PID[:SERIAL]|BUS:ADDR ...] \
         [--probe-cpu-topology [--cpus N]] [--capabilities [--json]] [--version]"
    );
    std::process::exit(2);
}

fn validate_passed_fd(fd: RawFd, flag: &str) -> Result<RawFd, String> {
    if fd < 3 {
        return Err(format!("invalid {flag} '{fd}' (must be >= 3)"));
    }
    Ok(fd)
}

pub(crate) fn resolve_gpu_backend_config(
    cli_backend: Option<&str>,
    env_backend: Option<&str>,
) -> Result<(String, bool), String> {
    if let Some(raw) = cli_backend {
        let parsed =
            parse_gpu_backend_spec(raw).map_err(|e| format!("invalid --gpu-backend: {e}"))?;
        return Ok((parsed, true));
    }
    if let Some(raw) = env_backend {
        if !raw.trim().is_empty() {
            let parsed = parse_gpu_backend_spec(raw)
                .map_err(|e| format!("invalid KIDO_GPU_BACKEND: {e}"))?;
            return Ok((parsed, false));
        }
    }
    Ok(("auto".to_string(), false))
}

pub(crate) fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliConfig, String> {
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
    let mut tso = false;
    let mut ipa_granule = IpaGranule::Auto;
    let mut boot_args: Option<String> = None;
    let mut cmdline_file: Option<PathBuf> = None;
    let mut console_log: Option<PathBuf> = None;
    let mut console_max: u64 = DEFAULT_CONSOLE_MAX_BYTES;
    let mut pin_cpus: Option<String> = None;
    let mut pin_pcores = false;
    let mut gpu_pin_cpus: Option<String> = None;
    let mut power_profile_cli: Option<crate::power_profile::PowerProfile> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut disk_sync = DiskSyncMode::Full;
    let mut disk_sync_explicit = false;
    let mut blk_workers_cli: Option<BlkWorkerConfig> = None;
    let mut mac = DEFAULT_GUEST_MAC;
    let mut mac_explicit = false;
    let mut forwards: Vec<ForwardSpec> = Vec::new();
    let mut restrict = false;
    let mut net_unix: Option<PathBuf> = None;
    let mut net_egress: Option<String> = None;
    let mut blocked_host_ipv4: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut no_host_net = false;
    let mut hugepages = false;
    let mut thp_cli: Option<ThpPolicy> = None;
    let mut isolation = IsolationProfile::Standard;
    let mut core_sched_share_pid: Option<u32> = None;
    let mut vsock_cid: Option<u64> = None;
    let mut landlock_rw: Vec<PathBuf> = Vec::new();
    let mut landlock_ro: Vec<PathBuf> = Vec::new();
    let mut gpu = false;
    let mut no_guest_dmabuf = false;
    let mut gpu_memory_mib: usize = 0;
    let mut gpu_bar_size: Option<u64> = None;
    let mut gpu_max_slots: u32 = DEFAULT_MAX_GPU_SLOTS;
    let mut gpu_drain_timeout: Option<Duration> = HotplugPolicy::default().gpu_drain_timeout;
    let mut gpu_worker_flag: Option<PathBuf> = None;
    let mut vk_worker_flag: Option<PathBuf> = None;
    let mut gpu_backend_flag: Option<String> = None;
    let mut gpu_trace: Option<PathBuf> = None;
    let mut gpu_profile = GpuProfile::default();
    let mut has_gpu_profile_flag = false;
    let mut web_display_raw: Option<String> = None;
    let mut web_display_token_raw: Option<String> = None;
    let mut web_display_size_raw: Option<String> = None;
    let mut web_display_input_only = false;
    let mut kms_display_raw: Option<String> = None;
    let mut seamless_sock_raw: Option<String> = None;
    let mut wayland_display = false;
    let mut display_ipc_raw: Option<String> = None;
    let mut wayland_output_raw: Option<String> = None;
    let mut wayland_fullscreen = false;
    let mut wayland_size_raw: Option<String> = None;
    let mut wayland_sink: Option<PathBuf> = None;
    let mut display_scale: Option<u32> = None;
    let mut display_refresh: Option<u32> = None;
    let mut input_evdev: Vec<EvdevSpec> = Vec::new();
    let mut input_evdev_grab = false;
    let mut audio: Option<AudioMode> = None;
    let mut audio_ipc: Option<PathBuf> = None;
    let mut audio_vm_id: Option<String> = None;
    let mut audio_mic: MicPolicy = MicPolicy::Share;
    let mut audio_mic_explicit = false;
    let mut npu = false;
    let mut npu_memory_mib: usize = 0;
    let mut npu_worker: Option<PathBuf> = None;
    let mut usb_xhci = false;
    let mut usb_gamepad = false;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut usb_passthrough: Vec<UsbPassthroughSpec> = Vec::new();
    let mut vma2_draft = Vma2CliDraft::default();

    while let Some(flag) = iter.next() {
        if flag == "--apple-vma2" {
            vma2_draft.enabled = true;
            continue;
        }
        if flag == "--vma2-verbose" {
            vma2_draft.verbose = true;
            continue;
        }
        if flag == "--vma2-patch" {
            vma2_draft.patch = Some(true);
            continue;
        }
        if flag == "--no-vma2-patch" {
            vma2_draft.patch = Some(false);
            continue;
        }
        if flag == "--vma2-full-os" {
            vma2_draft.full_os = true;
            continue;
        }
        if flag == "--vma2-isa-compat" {
            vma2_draft.isa_compat = Some(true);
            continue;
        }
        if flag == "--no-vma2-isa-compat" {
            vma2_draft.isa_compat = Some(false);
            continue;
        }
        if flag == "--restrict" {
            restrict = true;
            continue;
        }
        if flag == "--gpu" {
            gpu = true;
            continue;
        }
        if flag == "--no-guest-dmabuf" {
            no_guest_dmabuf = true;
            continue;
        }
        if flag == "--web-display-input-only" {
            web_display_input_only = true;
            continue;
        }
        if flag == "--wayland-display" {
            wayland_display = true;
            continue;
        }
        if flag == "--wayland-fullscreen" {
            wayland_fullscreen = true;
            continue;
        }
        if flag == "--npu" {
            npu = true;
            continue;
        }
        if flag == "--usb-xhci" {
            usb_xhci = true;
            continue;
        }
        if flag == "--usb-gamepad" {
            usb_gamepad = true;
            continue;
        }
        if flag == "--input-evdev-grab" {
            input_evdev_grab = true;
            continue;
        }
        if flag == "--sound" {
            audio = Some(AudioMode::Auto);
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
        if flag == "--pin-pcores" {
            pin_pcores = true;
            continue;
        }
        if flag == "--tso" {
            tso = true;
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
            "--thp" => {
                thp_cli = Some(ThpPolicy::parse(&val)?);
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
            "--ipa-granule" => {
                ipa_granule = IpaGranule::parse(&val)?;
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
            "--pin-cpus" | "--pin-vcpus" => {
                let _ = crate::cpu_topology::PinPolicy::parse(&val)
                    .map_err(|e| format!("invalid {flag_name} '{val}': {e}"))?;
                pin_cpus = Some(val);
            }
            "--gpu-pin-cpus" => {
                let _ = crate::affinity::parse_cpu_list(&val)
                    .map_err(|e| format!("invalid --gpu-pin-cpus '{val}': {e}"))?;
                gpu_pin_cpus = Some(val);
            }
            "--power-profile" => {
                let parsed = crate::power_profile::PowerProfile::parse(&val)
                    .map_err(|e| format!("invalid --power-profile '{val}': {e}"))?;
                power_profile_cli = Some(parsed);
            }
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
            "--blk-workers" => {
                blk_workers_cli = Some(BlkWorkerConfig::parse(&val)?);
            }
            "--mac" => {
                mac = parse_mac(&val)?;
                mac_explicit = true;
            }
            "--forward" => forwards.push(parse_forward(&val)?),
            "--net-unix" => {
                net_unix = Some(validate_net_unix_path(&val)?);
            }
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
            "--gpu-backend" => gpu_backend_flag = Some(val),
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
            "--seamless-sock" => seamless_sock_raw = Some(val),
            "--display-ipc" => display_ipc_raw = Some(val),
            "--wayland-output" => wayland_output_raw = Some(val),
            "--wayland-size" => wayland_size_raw = Some(val),
            "--wayland-sink" => wayland_sink = Some(PathBuf::from(val)),
            "--display-scale" => {
                let sc = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --display-scale '{val}' (expected 1 or 2)"))?;
                if sc != 1 && sc != 2 {
                    return Err(format!("invalid --display-scale '{val}' (expected 1 or 2)"));
                }
                display_scale = Some(sc);
            }
            "--display-refresh" => {
                let hz = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --display-refresh '{val}' (expected 60 or 120)"))?;
                if hz != 60 && hz != 120 {
                    return Err(format!(
                        "invalid --display-refresh '{val}' (expected 60 or 120)"
                    ));
                }
                display_refresh = Some(hz);
            }
            "--input-evdev" => {
                if input_evdev.len() >= 16 {
                    return Err("too many --input-evdev entries (max 16)".to_string());
                }
                input_evdev.push(EvdevSpec::parse(&val)?);
            }
            "--audio" => {
                let (mode, sock) = AudioMode::parse_spec(&val)?;
                audio = Some(mode);
                if let Some(p) = sock {
                    audio_ipc = Some(p);
                }
            }
            "--audio-ipc" => {
                if val.trim().is_empty() {
                    return Err("invalid --audio-ipc value (empty socket path)".to_string());
                }
                audio_ipc = Some(PathBuf::from(val));
            }
            "--audio-vm-id" => {
                kido_audio_ipc::protocol::validate_vm_id(&val)?;
                audio_vm_id = Some(val);
            }
            "--audio-mic" => {
                audio_mic = MicPolicy::parse(&val)?;
                audio_mic_explicit = true;
            }
            "--npu-memory" => {
                npu_memory_mib = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --npu-memory '{val}'"))?;
            }
            "--npu-worker" => npu_worker = Some(PathBuf::from(val)),
            "--usb-passthrough" => {
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = val;
                    return Err("--usb-passthrough is only supported on Linux hosts".to_string());
                }
                #[cfg(target_os = "linux")]
                {
                    if usb_passthrough.len() >= crate::usb::xhci::XHCI_MAX_PORTS {
                        return Err(format!(
                            "too many --usb-passthrough entries (max {})",
                            crate::usb::xhci::XHCI_MAX_PORTS
                        ));
                    }
                    let spec = UsbPassthroughSpec::parse(&val)?;
                    if let Some(existing) = usb_passthrough
                        .iter()
                        .find(|other| spec.conflicts_with(other))
                    {
                        return Err(format!(
                            "conflicting or duplicate --usb-passthrough entries '{existing}' and '{spec}'"
                        ));
                    }
                    usb_passthrough.push(spec);
                    usb_xhci = true;
                }
            }
            "--devicetree" => vma2_draft.devicetree = Some(PathBuf::from(val)),
            "--trustcache" => vma2_draft.trustcaches.push(PathBuf::from(val)),
            "--ramdisk" => vma2_draft.ramdisk = Some(PathBuf::from(val)),
            "--vma2-el1-shim" => vma2_draft.el1_shim = Some(PathBuf::from(val)),
            "--vma2-sip" => {
                let raw = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X"));
                let parsed = if let Some(hex) = raw {
                    u64::from_str_radix(hex, 16)
                } else {
                    val.parse::<u64>()
                }
                .map_err(|_| format!("invalid --vma2-sip '{val}'"))?;
                vma2_draft.sip = Some(parsed);
            }
            "--guest-profile" => {
                vma2_draft.guest_profile =
                    Some(crate::vma2::adt::Vma2GuestProfile::parse(&val)?);
            }
            "--vma2-boot-uuid" => {
                vma2_draft.boot_uuid = Some(crate::vma2::adt::validate_uuid_str(&val)?);
            }
            "--vma2-preboot-uuid" => {
                vma2_draft.preboot_uuid = Some(crate::vma2::adt::validate_uuid_str(&val)?);
            }
            "--vma2-os-version" => {
                crate::vma2::adt::validate_os_version_str(&val)?;
                vma2_draft.os_version = Some(val);
            }
            "--vma2-auxkc" => vma2_draft.auxkc = Some(PathBuf::from(val)),
            "--vma2-nvram" => vma2_draft.nvram = Some(PathBuf::from(val)),
            "--vma2-chip-name" => vma2_draft.host_overrides.chip_name = Some(val),
            "--vma2-product-name" => vma2_draft.host_overrides.product_name = Some(val),
            "--vma2-dram-type" => vma2_draft.host_overrides.dram_type = Some(val),
            "--vma2-dram-vendor" => vma2_draft.host_overrides.dram_vendor = Some(val),
            "--vma2-display-name" => vma2_draft.host_overrides.display_name = Some(val),
            other => return Err(format!("unknown flag '{other}'")),
        }
    }

    if pin_pcores {
        if pin_cpus.is_some() {
            return Err("--pin-pcores cannot be combined with --pin-cpus/--pin-vcpus".to_string());
        }
        pin_cpus = Some("all-pcores".to_string());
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
    let env_gpu_backend = if gpu_backend_flag.is_none() {
        std::env::var("KIDO_GPU_BACKEND").ok()
    } else {
        None
    };
    let (gpu_backend, gpu_backend_explicit) =
        resolve_gpu_backend_config(gpu_backend_flag.as_deref(), env_gpu_backend.as_deref())?;
    if gpu_backend_explicit && !gpu && restore.is_none() && gpu_worker.is_none() {
        return Err("--gpu-backend requires --gpu or --restore".to_string());
    }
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
    if !wayland_display {
        if let Ok(env_wl) = std::env::var("KIDO_WAYLAND_DISPLAY") {
            if matches!(env_wl.trim(), "1" | "true" | "yes" | "on") {
                wayland_display = true;
            }
        }
    }
    if display_ipc_raw.is_none() {
        if let Ok(env_ipc) = std::env::var("KIDO_DISPLAY_IPC") {
            if !env_ipc.trim().is_empty() {
                display_ipc_raw = Some(env_ipc);
            }
        }
    }
    if wayland_output_raw.is_none() {
        if let Ok(env_out) = std::env::var("KIDO_WAYLAND_OUTPUT") {
            if !env_out.trim().is_empty() {
                wayland_output_raw = Some(env_out);
            }
        }
    }
    let display_ipc = match display_ipc_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(format!("invalid --display-ipc socket path '{raw}'"));
            }
            Some(PathBuf::from(trimmed))
        }
        None => None,
    };
    let wayland_output = match wayland_output_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() >= 64 || trimmed.contains('\0') {
                return Err(format!("invalid --wayland-output '{raw}'"));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    let wayland_enabled = wayland_display || display_ipc.is_some();
    if wayland_display && display_ipc.is_some() {
        return Err(
            "--wayland-display cannot be combined with --display-ipc (choose auto-spawn or external socket)"
                .to_string(),
        );
    }
    if wayland_enabled && !gpu {
        return Err("--wayland-display/--display-ipc requires --gpu".to_string());
    }
    if wayland_enabled && gpu_profile.mode == GpuMode::Compute {
        return Err(
            "--wayland-display/--display-ipc requires graphics capability (cannot be combined with --gpu-mode compute)"
                .to_string(),
        );
    }
    if (wayland_output.is_some()
        || wayland_fullscreen
        || wayland_size_raw.is_some()
        || wayland_sink.is_some())
        && !wayland_enabled
    {
        return Err(
            "--wayland-output/--wayland-fullscreen/--wayland-size/--wayland-sink require --wayland-display or --display-ipc"
                .to_string(),
        );
    }
    let wayland_size_explicit = wayland_size_raw.is_some();
    let wayland_size = match wayland_size_raw {
        Some(ref raw) => web_display::parse_web_display_size(raw)?,
        None => (
            web_display::DEFAULT_DISPLAY_WIDTH,
            web_display::DEFAULT_DISPLAY_HEIGHT,
        ),
    };
    let mut kms_display = match kms_display_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() >= 160 || trimmed.contains("..") {
                return Err(format!("invalid --kms-display spec '{raw}'"));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    let seamless_sock = match seamless_sock_raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() >= 104 || trimmed.contains('\0') {
                return Err(format!("invalid --seamless-sock path '{raw}'"));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };
    if seamless_sock.is_some() && !gpu {
        return Err("--seamless-sock requires --gpu".to_string());
    }
    if seamless_sock.is_some() && gpu_profile.mode == GpuMode::Compute {
        return Err(
            "--seamless-sock requires graphics capability (cannot be combined with --gpu-mode compute)"
                .to_string(),
        );
    }
    if seamless_sock.is_some() && restore.is_some() {
        return Err("--seamless-sock cannot be combined with --restore".to_string());
    }
    if seamless_sock.is_some() && slot_wait_fd.is_some() {
        return Err("--seamless-sock cannot be combined with --slot-wait".to_string());
    }
    #[cfg(not(target_os = "linux"))]
    if seamless_sock.is_some() {
        return Err("--seamless-sock is supported on Linux hosts with kido-vk-worker only".to_string());
    }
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
    if seamless_sock.is_some() && web_display.is_none() && kms_display.is_none() && !wayland_enabled
    {
        return Err(
            "--seamless-sock requires an active display path (--web-display, --kms-display, or --wayland-display)"
                .to_string(),
        );
    }
    if wayland_enabled && (web_display.is_some() || kms_display.is_some()) {
        return Err(
            "--wayland-display/--display-ipc cannot be combined with --web-display or --kms-display"
                .to_string(),
        );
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
    if web_display_input_only && web_display.is_none() {
        return Err("--web-display-input-only requires --web-display".to_string());
    }
    if input_evdev_grab && input_evdev.is_empty() {
        return Err("--input-evdev-grab requires at least one --input-evdev".to_string());
    }
    let web_display_token = match web_display {
        Some(bind_addr) => web_display::resolve_web_display_token_for_bind(
            web_display_token_raw.as_deref(),
            bind_addr,
        )?,
        None => None,
    };
    let web_display_size_explicit = web_display_size_raw.is_some();
    let web_display_size = match web_display_size_raw {
        Some(ref raw) => web_display::parse_web_display_size(raw)?,
        None => (
            web_display::DEFAULT_DISPLAY_WIDTH,
            web_display::DEFAULT_DISPLAY_HEIGHT,
        ),
    };
    if vma2_draft.enabled {
        vma2_draft.apply_display_hints(
            &mut kms_display,
            web_display_size_explicit.then_some(web_display_size),
            wayland_size_explicit.then_some(wayland_size),
            display_scale,
            display_refresh,
        )?;
    }
    let vma2 = vma2_draft.finalize(
        restore.is_some(),
        slot_wait_fd.is_some(),
        wayland_enabled,
        display_scale,
        display_refresh,
    )?;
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
    if (usb_xhci || usb_gamepad || !usb_passthrough.is_empty()) && restore.is_some() {
        return Err(
            "--usb-xhci/--usb-gamepad/--usb-passthrough cannot currently be combined with --restore"
                .to_string(),
        );
    }
    let mut seen_shares = std::collections::HashSet::new();
    for sh in &shares {
        if !seen_shares.insert(sh.name.as_str()) {
            return Err(format!("duplicate share name '{}'", sh.name));
        }
    }
    // Slot 3 is reserved for dormant virtio-metal; slot 23 is optional virtio-sound;
    // slot 24 is optional xHCI USB controller; slots 26..=28 are optional virtio-input;
    // slot 29 is optional virtio-npu; slot 30 is optional virtio-vsock; slot 31 is virtio-rng.
    // Extra disks are allocated contiguously starting after slot 3 (plus 1 if virtio-fs is
    // present) and must stay strictly below the lowest occupied fixed high slot.
    if audio_ipc.is_some() {
        match audio {
            None => audio = Some(AudioMode::Ipc),
            Some(AudioMode::Ipc) => {}
            Some(other) => {
                return Err(format!(
                    "--audio-ipc cannot be combined with --audio {}",
                    other.as_str()
                ));
            }
        }
    } else if audio == Some(AudioMode::Ipc) {
        return Err(
            "--audio ipc requires a socket path (--audio ipc:PATH or --audio-ipc PATH)".to_string(),
        );
    }
    if (audio_mic_explicit || audio_vm_id.is_some()) && audio != Some(AudioMode::Ipc) {
        return Err(
            "--audio-mic and --audio-vm-id require IPC audio mode (--audio ipc:PATH or --audio-ipc PATH)"
                .to_string(),
        );
    }
    let default_audio_on = vma2.enabled;
    let want_sound_cold = resolve_sound_slot_plan(
        restore.is_some(),
        audio,
        default_audio_on,
        web_display.is_some() || wayland_enabled,
        kms_display.is_some(),
        false,
        isolation.is_hardened(),
    )
    .is_some();
    let lowest_fixed_high_slot: usize = if want_sound_cold {
        crate::PCI_SLOT_VIRTIO_SOUND as usize
    } else if usb_xhci || usb_gamepad || !usb_passthrough.is_empty() {
        crate::PCI_SLOT_XHCI as usize
    } else if !input_evdev.is_empty()
        || web_display.is_some()
        || kms_display.is_some()
        || wayland_enabled
    {
        crate::PCI_SLOT_VIRTIO_INPUT_KBD as usize
    } else if npu {
        crate::PCI_SLOT_VIRTIO_NPU as usize
    } else if vsock_cid.is_some() {
        crate::PCI_SLOT_VIRTIO_VSOCK as usize
    } else {
        crate::PCI_SLOT_VIRTIO_RNG as usize
    };
    let max_extra_disks = lowest_fixed_high_slot.saturating_sub(4 + usize::from(!shares.is_empty()));
    if extra_disks.len() > max_extra_disks {
        return Err(format!(
            "too many extra disks ({}, max {max_extra_disks})",
            extra_disks.len()
        ));
    }
    let slot_wait_conflict = gpu
        || npu
        || usb_xhci
        || usb_gamepad
        || !usb_passthrough.is_empty()
        || !shares.is_empty()
        || vsock_cid.is_some();
    if slot_wait_fd.is_some() && slot_wait_conflict {
        return Err(
            "--slot-wait cannot be combined with --gpu, --npu, --usb-xhci, --usb-gamepad, --usb-passthrough, --share, or --vsock-cid"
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

    if !usb_passthrough.is_empty() && isolation.is_hardened() {
        return Err(format!(
            "--isolation={} does not permit --usb-passthrough",
            isolation.as_str()
        ));
    }

    if restrict && net_unix.is_some() {
        return Err("--restrict and --net-unix cannot be combined".to_string());
    }
    if net_egress.is_some() && net_unix.is_some() {
        return Err("--net-egress and --net-unix cannot be combined".to_string());
    }

    if net_unix.is_none() {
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
        if no_host_net && net_egress.is_some() && parsed_egress.mode != crate::net::EgressMode::None
        {
            return Err(
                "--no-host-net cannot be combined with active --net-egress (only --net-egress=none is allowed)"
                    .to_string(),
            );
        }
    }

    let power_profile = if let Some(parsed) = power_profile_cli {
        parsed
    } else {
        let env_val = std::env::var(crate::power_profile::ENV_POWER_PROFILE).ok();
        crate::power_profile::PowerProfile::resolve(None, env_val.as_deref())
            .map_err(|e| format!("{}: {e}", crate::power_profile::ENV_POWER_PROFILE))?
    };

    let thp_explicit = thp_cli.is_some();
    let thp = if let Some(parsed) = thp_cli {
        if hugepages && parsed == ThpPolicy::Never {
            return Err("--hugepages cannot be combined with --thp never".to_string());
        }
        parsed
    } else if hugepages {
        ThpPolicy::Always
    } else {
        let env_val = std::env::var(ENV_THP_POLICY).ok();
        ThpPolicy::resolve(None, env_val.as_deref())
            .map_err(|e| format!("{ENV_THP_POLICY}: {e}"))?
    };
    if thp == ThpPolicy::Always {
        hugepages = true;
    }

    let blk_workers = if let Some(parsed) = blk_workers_cli {
        parsed
    } else {
        let env_val = std::env::var(ENV_BLK_WORKERS).ok();
        BlkWorkerConfig::resolve(None, env_val.as_deref())
            .map_err(|e| format!("{ENV_BLK_WORKERS}: {e}"))?
    };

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
        tso,
        ipa_granule,
        boot_args: boot_args.unwrap_or_default(),
        cmdline_file,
        console_log,
        console_max,
        pin_cpus,
        gpu_pin_cpus,
        power_profile,
        state_file,
        disk_sync,
        disk_sync_explicit,
        blk_workers,
        mac,
        mac_explicit,
        forwards,
        restrict,
        net_unix,
        net_egress,
        blocked_host_ipv4,
        no_host_net,
        hugepages,
        thp,
        thp_explicit,
        isolation,
        core_sched_share_pid,
        vsock_cid,
        landlock_rw,
        landlock_ro,
        gpu,
        no_guest_dmabuf,
        gpu_memory_mib,
        gpu_memory_explicit,
        gpu_bar_size,
        gpu_max_slots,
        gpu_drain_timeout,
        gpu_worker,
        gpu_backend,
        gpu_backend_explicit,
        gpu_trace,
        gpu_profile,
        web_display,
        web_display_token,
        web_display_size,
        web_display_input_only,
        kms_display,
        seamless_sock,
        wayland_display,
        display_ipc,
        wayland_output,
        wayland_fullscreen,
        wayland_size,
        wayland_sink,
        display_scale,
        display_refresh,
        input_evdev,
        input_evdev_grab,
        audio,
        audio_ipc,
        audio_vm_id,
        audio_mic,
        npu,
        npu_memory_mib,
        npu_worker,
        usb_xhci,
        usb_gamepad,
        usb_passthrough,
        vma2,
    })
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

/// Resolves the `VirtioMetal` BAR4 aperture size, rejecting an explicit `--gpu-bar-size`
/// that conflicts with the checkpointed `metal-state.kmst` BAR4 size on restore.
#[cfg_attr(
    not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
    )),
    allow(dead_code)
)]
pub(crate) fn resolve_gpu_bar_size(
    explicit_bar_size: Option<u64>,
    kmst_bar_size: Option<u64>,
    default_bar_size: u64,
) -> Result<u64, String> {
    if let (Some(explicit), Some(saved)) = (explicit_bar_size, kmst_bar_size) {
        if explicit != saved {
            return Err(format!(
                "--gpu-bar-size {explicit:#x} does not match checkpoint BAR4 size {saved:#x}"
            ));
        }
    }
    Ok(explicit_bar_size.or(kmst_bar_size).unwrap_or(default_bar_size))
}

/// Fails closed when a warm `--slot-wait` restore (without `--restore`) attempts to resume
/// a snapshot containing a live GPU checkpoint (`metal-state.kmst`) or cannot verify dormancy.
#[cfg_attr(
    not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
    )),
    allow(dead_code)
)]
pub(crate) fn validate_warm_slot_gpu_restore(
    snap_has_metal: bool,
    restore_dir: Option<&Path>,
    parent_ram_dir: Option<&Path>,
    gpu_requested: bool,
) -> Result<(), String> {
    if !snap_has_metal || restore_dir.is_some() {
        return Ok(());
    }
    if gpu_requested {
        return Err(
            "warm-slot restore does not support live GPU checkpoints; use direct --restore"
                .to_string(),
        );
    }
    match parent_ram_dir {
        Some(dir) if !dir.join(crate::virtio::metal::KMST_FILE_NAME).exists() => Ok(()),
        _ => Err(
            "warm-slot restore cannot resume GPU snapshot without --restore (metal-state.kmst check required)"
                .to_string(),
        ),
    }
}

/// Decides which `VirtioInput` PCI slots (keyboard, tablet, mouse) to attach.
///
/// On restore, attaches ONLY the input PCI slots recorded in the snapshot so toggling
/// `--web-display` on restore never alters PCI slot topology.
#[cfg_attr(
    not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
    )),
    allow(dead_code)
)]
pub(crate) fn resolve_input_slot_plan(
    is_restore: bool,
    want_web_display: bool,
    want_kms_display: bool,
    want_evdev: bool,
    snap_has_kbd: bool,
    snap_has_tablet: bool,
    snap_has_mouse: bool,
) -> (bool, bool, bool) {
    if is_restore {
        (snap_has_kbd, snap_has_tablet, snap_has_mouse)
    } else {
        let base = want_web_display || want_kms_display || want_evdev;
        (base, base, want_evdev)
    }
}

/// Decides whether `VirtioSound` (PCI `1af4:1059` at slot 23) should be attached and which
/// `AudioBackendMode` backend to instantiate.
///
/// On restore, attaches `VirtioSound` if and only if the snapshot PCI topology includes it
/// (downgrading host audio to `Null` under `--audio none`, `--audio null`, or hardened
/// isolation while preserving guest PCI slot topology).
/// On cold boot, explicit `--audio none` omits `VirtioSound` completely (zero PCI slot,
/// zero threads, zero audio backend allocations) even when a display or hardened isolation
/// is active; otherwise attaches by default for desktop/display VMs (`default_audio_on`,
/// `--web-display`, or `--kms-display`), and stays off for headless VMs unless explicitly
/// requested via `--audio auto|null` or `--sound`.
#[cfg_attr(
    not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
    )),
    allow(dead_code)
)]
pub(crate) fn resolve_sound_slot_plan(
    is_restore: bool,
    audio_flag: Option<AudioMode>,
    default_audio_on: bool,
    want_web_display: bool,
    want_kms_display: bool,
    snap_has_sound: bool,
    hardened_isolation: bool,
) -> Option<AudioBackendMode> {
    if is_restore {
        if !snap_has_sound {
            return None;
        }
        if hardened_isolation {
            return Some(AudioBackendMode::Null);
        }
        return match audio_flag {
            Some(AudioMode::None | AudioMode::Null) => Some(AudioBackendMode::Null),
            Some(AudioMode::Ipc) => Some(AudioBackendMode::Ipc),
            Some(AudioMode::Auto) | None => Some(AudioBackendMode::Auto),
        };
    }
    let requested = match audio_flag {
        Some(AudioMode::None) => return None,
        Some(AudioMode::Null) => AudioBackendMode::Null,
        Some(AudioMode::Auto) => AudioBackendMode::Auto,
        Some(AudioMode::Ipc) => AudioBackendMode::Ipc,
        None if default_audio_on || want_web_display || want_kms_display => AudioBackendMode::Auto,
        None => return None,
    };
    if hardened_isolation && matches!(requested, AudioBackendMode::Auto | AudioBackendMode::Ipc) {
        Some(AudioBackendMode::Null)
    } else {
        Some(requested)
    }
}

impl CliConfig {
    /// Builds [`IpcAudioConfig`] when IPC audio mode is configured.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub(crate) fn audio_ipc_config(&self) -> Option<IpcAudioConfig> {
        let socket_path = self.audio_ipc.clone()?;
        let vm_id = self
            .audio_vm_id
            .clone()
            .unwrap_or_else(IpcAudioConfig::default_vm_id);
        Some(IpcAudioConfig {
            socket_path,
            vm_id,
            mic_policy: self.audio_mic.clone(),
        })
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

pub(crate) fn resolve_egress_policy_with_env(
    cfg: &CliConfig,
    env_spec: Option<&str>,
    env_strict: bool,
) -> Result<crate::net::EgressPolicy, String> {
    if cfg.net_unix.is_some() {
        if cfg.restrict {
            return Err("--restrict and --net-unix cannot be combined".to_string());
        }
        if cfg.net_egress.is_some() {
            return Err("--net-egress and --net-unix cannot be combined".to_string());
        }
        // Keep in-VMM direct AF_INET egress fail-closed; outbound TCP/DNS go exclusively to net_unix.
        return Ok(crate::net::EgressPolicy::deny_all()
            .with_blocked_host_ipv4s(cfg.blocked_host_ipv4.iter().copied()));
    }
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
    let env_thp = std::env::var(ENV_THP_POLICY).ok();
    apply_slot_claim_with_env_full(cfg, claim, env_spec.as_deref(), env_strict, env_thp.as_deref())
}

#[cfg(test)]
pub(crate) fn apply_slot_claim_with_env(
    cfg: &mut CliConfig,
    claim: crate::slot::SlotClaim,
    env_spec: Option<&str>,
    env_strict: bool,
) -> Result<(Option<PathBuf>, Option<PathBuf>, IsolationProfile), String> {
    let env_thp = std::env::var(ENV_THP_POLICY).ok();
    apply_slot_claim_with_env_full(cfg, claim, env_spec, env_strict, env_thp.as_deref())
}

#[cfg_attr(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)), allow(dead_code))]
pub(crate) fn apply_slot_claim_with_env_full(
    cfg: &mut CliConfig,
    claim: crate::slot::SlotClaim,
    env_spec: Option<&str>,
    env_strict: bool,
    env_thp: Option<&str>,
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

    let next_net_unix = claim.net_unix.or_else(|| cfg.net_unix.clone());
    if next_net_unix.is_some() && claim.restrict {
        return Err("slot claim cannot combine restrict and net_unix".to_string());
    }
    if next_net_unix.is_some() && claim.net_egress.is_some() {
        return Err("slot claim cannot combine net_egress and net_unix".to_string());
    }

    let next_net_egress = if next_net_unix.is_some() {
        None
    } else if let Some(spec) = claim.net_egress {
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
    if next_net_unix.is_none() {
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
    cfg.net_unix = next_net_unix;
    cfg.net_egress = next_net_egress;
    cfg.console_log = claim.console_log;
    cfg.console_max = claim.console_max;
    cfg.state_file = claim.state_file;
    cfg.control_sock = claim.control_sock;
    cfg.pin_cpus = claim.pin_cpus;
    cfg.hugepages = claim.hugepages;
    if !cfg.thp_explicit {
        cfg.thp = if claim.hugepages {
            ThpPolicy::Always
        } else {
            ThpPolicy::resolve(None, env_thp).map_err(|e| format!("{ENV_THP_POLICY}: {e}"))?
        };
    }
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

    // Grant ResolveUnixSocket ONLY on the exact configured proxy socket inode (never a
    // directory, and enforced via S_IFSOCK on the opened O_PATH|O_NOFOLLOW descriptor).
    if let Some(ref sock) = cfg.net_unix {
        if sock.is_absolute()
            && !sock
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            policy.push_unix_connect_socket(sock.clone());
        }
    }

    policy.no_host_net = cfg.no_host_net;
    policy
}

/// Grants least-privilege `DeviceIoctl` (`READ_FILE | WRITE_FILE | READ_DIR | IOCTL_DEV`)
/// Landlock access to `dev_snd` when and only when host ALSA PCM audio is actively attached
/// and isolation is not hardened (`--isolation=tenant` / `--isolation=strict`).
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn apply_host_audio_landlock_policy_with_dir(
    policy: &mut crate::hardening::LandlockPolicy,
    host_audio_active: bool,
    hardened_isolation: bool,
    dev_snd: &Path,
) {
    if host_audio_active
        && !hardened_isolation
        && dev_snd.is_dir()
        && is_safe_landlock_dir(dev_snd)
    {
        policy.push_device_ioctl(dev_snd.to_path_buf());
    }
}

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn apply_host_audio_landlock_policy(
    policy: &mut crate::hardening::LandlockPolicy,
    host_audio_active: bool,
    hardened_isolation: bool,
) {
    apply_host_audio_landlock_policy_with_dir(
        policy,
        host_audio_active,
        hardened_isolation,
        Path::new("/dev/snd"),
    );
}

/// Returns true if `path` is a shared per-user runtime root (such as `/run/user/<uid>`
/// or bare `$XDG_RUNTIME_DIR`) that hosts unrelated desktop/systemd/D-Bus sockets and
/// must never be opened as a Landlock directory rule.
#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]
fn is_broad_runtime_user_dir(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let norm = s.trim_end_matches('/');
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim_end_matches('/');
        if !trimmed.is_empty() && norm == trimmed {
            return true;
        }
    }
    for prefix in ["/run/user/", "/var/run/user/"] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                return true;
            }
        }
    }
    norm == "/run/user" || norm == "/var/run/user" || norm == "/var/run"
}

/// Grants least-privilege Landlock access (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX` only on ABI v9+,
/// zero file read/write/create/remove rights) for `IpcAudioBackend` so non-hardened VMs can
/// connect and reconnect to `kido-audio-worker` after Landlock confinement.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn apply_audio_ipc_landlock_policy(
    policy: &mut crate::hardening::LandlockPolicy,
    audio_ipc_socket: Option<&Path>,
    hardened_isolation: bool,
) {
    if hardened_isolation {
        return;
    }
    let Some(sock) = audio_ipc_socket else {
        return;
    };
    if let Some(parent) = resolve_parent_dir(sock) {
        if is_safe_landlock_dir(&parent) && !is_broad_runtime_user_dir(&parent) {
            policy.push_unix_connect(parent);
            return;
        }
    }
    // If the user explicitly placed a socket directly inside a broad directory (such as
    // `/tmp` or bare `/run/user/<uid>`), allow Unix connect ONLY on that exact existing
    // socket path rather than exposing sibling desktop or system sockets.
    if sock.is_absolute()
        && !sock
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && sock.exists()
    {
        policy.push_unix_connect(sock.to_path_buf());
    }
}

/// Pre-creates and verifies (`0700`, owner-only) a safe dedicated data-plane socket parent
/// directory (such as `<runtime_dir>/ipc`) before applying Landlock confinement so starting
/// `kido-vmm` before `kido-audio-worker` pins a live `O_PATH` directory FD instead of skipping
/// on `ENOENT` and failing permanently with `EACCES` on Landlock ABI v9+.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn prepare_audio_ipc_landlock_policy(
    policy: &mut crate::hardening::LandlockPolicy,
    audio_ipc_socket: Option<&Path>,
    hardened_isolation: bool,
) -> Result<(), String> {
    if hardened_isolation {
        return Ok(());
    }
    let Some(sock) = audio_ipc_socket else {
        return Ok(());
    };
    if let Some(parent) = resolve_parent_dir(sock) {
        if is_safe_landlock_dir(&parent) && !is_broad_runtime_user_dir(&parent) {
            kido_audio_ipc::ensure_private_socket_dir(&parent)?;
            policy.push_unix_connect(parent);
            return Ok(());
        }
    }
    apply_audio_ipc_landlock_policy(policy, Some(sock), false);
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ForwardProto;
    use crate::snapshot_ctl::*;
    use crate::virtio;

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

        // Bare port defaults to 127.0.0.1; omitting --web-display-token auto-generates 32 hex chars.
        let bare = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "8089",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(bare.web_display, Some("127.0.0.1:8089".parse().unwrap()));
        assert_eq!(bare.web_display_token.as_ref().map(String::len), Some(32));
        assert!(bare
            .web_display_token
            .as_deref()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_hexdigit()));
        assert_eq!(bare.web_display_size, (1280, 720));

        // Explicit --web-display-token none is allowed only on loopback addresses.
        let no_tok_v4 = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "127.0.0.1:8089",
                "--web-display-token",
                "none",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(no_tok_v4.web_display_token, None);

        let no_tok_v6 = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "[::1]:8089",
                "--web-display-token",
                "none",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(no_tok_v6.web_display_token, None);

        // Non-loopback bind without explicit token gets an auto-generated token.
        let public_auto = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--gpu",
                "--web-display",
                "0.0.0.0:8089",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(
            public_auto.web_display_token.as_ref().map(String::len),
            Some(32)
        );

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
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--web-display",
                "0.0.0.0:8080",
                "--web-display-token",
                "none",
            ],
            vec![
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--web-display",
                "192.0.2.10:8080",
                "--web-display-token",
                "none",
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

        let pinned = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--gpu",
                "--pin-cpus",
                "0,1,6,7,10,11",
                "--gpu-pin-cpus",
                "8,9",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(pinned.pin_cpus.as_deref(), Some("0,1,6,7,10,11"));
        assert_eq!(pinned.gpu_pin_cpus.as_deref(), Some("8,9"));

        for bad_pin in ["", "7-4", "abc"] {
            assert!(
                parse_args(
                    [
                        "kido-vmm",
                        "--kernel",
                        "/tmp/k",
                        "--gpu",
                        "--gpu-pin-cpus",
                        bad_pin,
                    ]
                    .iter()
                    .map(|s| s.to_string()),
                )
                .is_err(),
                "expected invalid --gpu-pin-cpus '{bad_pin}' to fail"
            );
            assert!(
                parse_args(
                    ["kido-vmm", "--kernel", "/tmp/k", "--pin-cpus", bad_pin]
                        .iter()
                        .map(|s| s.to_string()),
                )
                .is_err(),
                "expected invalid --pin-cpus '{bad_pin}' to fail"
            );
        }

        let auto_pin = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--pin-cpus", "auto"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(auto_pin.pin_cpus.as_deref(), Some("auto"));

        let vcpu_alias = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--pin-vcpus", "all-pcores"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(vcpu_alias.pin_cpus.as_deref(), Some("all-pcores"));

        let pcores_flag = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--pin-pcores"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(pcores_flag.pin_cpus.as_deref(), Some("all-pcores"));

        let none_pin = parse_args(
            ["kido-vmm", "--kernel", "/tmp/k", "--pin-cpus", "none"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(none_pin.pin_cpus.as_deref(), Some("none"));

        assert!(
            parse_args(
                [
                    "kido-vmm",
                    "--kernel",
                    "/tmp/k",
                    "--pin-pcores",
                    "--pin-cpus",
                    "auto",
                ]
                .iter()
                .map(|s| s.to_string()),
            )
            .is_err(),
            "expected --pin-pcores + --pin-cpus conflict to fail"
        );

        let pp_auto = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--power-profile",
                "auto",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(
            pp_auto.power_profile,
            crate::power_profile::PowerProfile::Auto
        );

        let pp_perf = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/k",
                "--power-profile=performance",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(
            pp_perf.power_profile,
            crate::power_profile::PowerProfile::Performance
        );

        for bad_pp in ["", "powersave", "turbo", "1"] {
            assert!(
                parse_args(
                    [
                        "kido-vmm",
                        "--kernel",
                        "/tmp/k",
                        "--power-profile",
                        bad_pp,
                    ]
                    .iter()
                    .map(|s| s.to_string()),
                )
                .is_err(),
                "expected invalid --power-profile '{bad_pp}' to fail"
            );
        }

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


    #[cfg(target_arch = "aarch64")]
    #[test]
    fn gpu_bar_size_warm_slot_and_input_restore_plan_invariants() {
        // Explicit --gpu-bar-size conflicting with metal-state.kmst must fail closed.
        assert_eq!(
            resolve_gpu_bar_size(None, Some(2 << 30), 4 << 30).unwrap(),
            2 << 30
        );
        assert_eq!(
            resolve_gpu_bar_size(Some(2 << 30), Some(2 << 30), 4 << 30).unwrap(),
            2 << 30
        );
        assert!(resolve_gpu_bar_size(Some(4 << 30), Some(2 << 30), 4 << 30).is_err());
        assert_eq!(resolve_gpu_bar_size(None, None, 4 << 30).unwrap(), 4 << 30);

        // Warm-slot restore must fail closed for snapshots containing metal-state.kmst
        // or when dormancy cannot be verified.
        let tmp_dir = std::env::temp_dir().join(format!(
            "kido-warm-slot-gpu-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        assert!(validate_warm_slot_gpu_restore(false, None, None, false).is_ok());
        assert!(validate_warm_slot_gpu_restore(true, Some(&tmp_dir), None, true).is_ok());
        assert!(validate_warm_slot_gpu_restore(true, None, Some(&tmp_dir), false).is_ok());
        assert!(validate_warm_slot_gpu_restore(true, None, None, false).is_err());
        assert!(validate_warm_slot_gpu_restore(true, None, Some(&tmp_dir), true).is_err());
        std::fs::write(tmp_dir.join(crate::virtio::metal::KMST_FILE_NAME), b"KMST").unwrap();
        assert!(validate_warm_slot_gpu_restore(true, None, Some(&tmp_dir), false).is_err());
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Toggling --web-display on restore must not alter VirtioInput PCI slot topology.
        assert_eq!(
            resolve_input_slot_plan(false, true, false, false, false, false, false),
            (true, true, false)
        );
        assert_eq!(
            resolve_input_slot_plan(true, true, false, false, false, false, false),
            (false, false, false)
        );
        assert_eq!(
            resolve_input_slot_plan(true, false, false, false, true, true, false),
            (true, true, false)
        );
        assert_eq!(
            resolve_input_slot_plan(true, true, false, false, true, true, true),
            (true, true, true)
        );

        // VirtioSound slot plan: default on for display/desktop guests, off for headless,
        // explicit --audio none omits VirtioSound completely even with display/isolation,
        // and restore preserves snapshot PCI topology.
        assert_eq!(
            resolve_sound_slot_plan(false, None, false, false, false, false, false),
            None
        );
        assert_eq!(
            resolve_sound_slot_plan(false, None, true, false, false, false, false),
            Some(AudioBackendMode::Auto)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, None, true, false, false, false, true),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, None, false, true, false, false, false),
            Some(AudioBackendMode::Auto)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, None, false, false, true, false, false),
            Some(AudioBackendMode::Auto)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::None), true, false, false, false, false),
            None
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::None), true, true, true, false, false),
            None
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::None), true, true, true, false, true),
            None
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::None), false, true, false, false, false),
            None
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Null), false, false, false, false, false),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Null), true, false, false, false, false),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Null), true, false, false, false, true),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Auto), false, false, false, false, false),
            Some(AudioBackendMode::Auto)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Auto), false, false, false, false, true),
            Some(AudioBackendMode::Null)
        );
        for mode in [None, Some(AudioMode::None), Some(AudioMode::Null), Some(AudioMode::Auto)] {
            assert_eq!(
                resolve_sound_slot_plan(true, mode, true, true, true, false, false),
                None
            );
        }
        assert_eq!(
            resolve_sound_slot_plan(true, Some(AudioMode::None), true, false, false, true, false),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(true, Some(AudioMode::Null), true, false, false, true, false),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(true, None, true, false, false, true, false),
            Some(AudioBackendMode::Auto)
        );
        assert_eq!(
            resolve_sound_slot_plan(true, None, true, false, false, true, true),
            Some(AudioBackendMode::Null)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Ipc), false, false, false, false, false),
            Some(AudioBackendMode::Ipc)
        );
        assert_eq!(
            resolve_sound_slot_plan(true, Some(AudioMode::Ipc), true, false, false, true, false),
            Some(AudioBackendMode::Ipc)
        );
        assert_eq!(
            resolve_sound_slot_plan(false, Some(AudioMode::Ipc), false, false, false, false, true),
            Some(AudioBackendMode::Null)
        );
    }

    #[test]
    fn parse_audio_flags_and_validation() {
        let base = ["kido-vmm", "--kernel", "/tmp/kc"];
        let default_cfg = parse_args(base.iter().map(|s| s.to_string())).unwrap();
        assert_eq!(default_cfg.audio, None);

        let auto_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "auto"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(auto_cfg.audio, Some(AudioMode::Auto));

        let sound_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--sound"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(sound_cfg.audio, Some(AudioMode::Auto));

        let null_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "null"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(null_cfg.audio, Some(AudioMode::Null));

        let none_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "none"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(none_cfg.audio, Some(AudioMode::None));

        let inline_none_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio=none"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(inline_none_cfg.audio, Some(AudioMode::None));

        let off_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "off"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(off_cfg.audio, Some(AudioMode::None));

        // Explicit --audio none overrides an earlier --sound, and vice versa.
        let override_none = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--sound",
                "--audio",
                "none",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(override_none.audio, Some(AudioMode::None));

        let override_sound = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio",
                "none",
                "--sound",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(override_sound.audio, Some(AudioMode::Auto));

        let null_backend = crate::virtio::sound::create_audio_backend(AudioBackendMode::Null);
        assert_eq!(null_backend.name(), "null");
        assert!(!null_backend.uses_host_device_nodes());

        assert!(parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "invalid"]
                .iter()
                .map(|s| s.to_string())
        )
        .is_err());

        let ipc_inline = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio",
                "ipc:/tmp/kido-audio.sock",
                "--audio-vm-id",
                "mac-1",
                "--audio-mic",
                "exclusive:usb-mic-0",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(ipc_inline.audio, Some(AudioMode::Ipc));
        assert_eq!(
            ipc_inline.audio_ipc,
            Some(PathBuf::from("/tmp/kido-audio.sock"))
        );
        assert_eq!(ipc_inline.audio_vm_id.as_deref(), Some("mac-1"));
        assert_eq!(
            ipc_inline.audio_mic,
            MicPolicy::Exclusive("usb-mic-0".to_string())
        );

        let ipc_flag = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio-ipc",
                "/tmp/kido-audio.sock",
                "--audio-mic",
                "mute",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert_eq!(ipc_flag.audio, Some(AudioMode::Ipc));
        assert_eq!(ipc_flag.audio_mic, MicPolicy::Mute);

        // --audio ipc without socket path, conflicting with --audio none, or --audio-mic /
        // --audio-vm-id outside IPC mode all fail closed cleanly.
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/tmp/kc", "--audio", "ipc"]
                .iter()
                .map(|s| s.to_string())
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio",
                "none",
                "--audio-ipc",
                "/tmp/kido-audio.sock"
            ]
            .iter()
            .map(|s| s.to_string())
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio",
                "auto",
                "--audio-mic",
                "mute"
            ]
            .iter()
            .map(|s| s.to_string())
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/kc",
                "--audio-vm-id",
                "mac-1"
            ]
            .iter()
            .map(|s| s.to_string())
        )
        .is_err());

        // Audio IPC Landlock policy grants least-privilege ResolveUnix ONLY on a dedicated
        // private data-plane subdirectory (never full RW, never bare /run/user/<uid>, never
        // sibling ctl/, and denied in hardened isolation mode).
        let mut std_pol = collect_vmm_landlock_policy(&ipc_inline);
        let dedicated_sock = Path::new("/run/user/1000/kido-audio/ipc/kido-audio.sock");
        apply_audio_ipc_landlock_policy(&mut std_pol, Some(dedicated_sock), false);
        assert!(std_pol
            .unix_connect_paths
            .contains(&PathBuf::from("/run/user/1000/kido-audio/ipc")));
        assert!(!std_pol
            .unix_connect_paths
            .contains(&PathBuf::from("/run/user/1000/kido-audio")));
        assert!(!std_pol
            .unix_connect_paths
            .contains(&PathBuf::from("/run/user/1000/kido-audio/ctl")));
        assert!(!std_pol
            .rw_paths
            .contains(&PathBuf::from("/run/user/1000/kido-audio/ipc")));

        let mut bare_xdg_pol = collect_vmm_landlock_policy(&ipc_inline);
        let bare_xdg_sock = Path::new("/run/user/1000/kido-audio.sock");
        apply_audio_ipc_landlock_policy(&mut bare_xdg_pol, Some(bare_xdg_sock), false);
        assert!(!bare_xdg_pol
            .unix_connect_paths
            .contains(&PathBuf::from("/run/user/1000")));
        assert!(!bare_xdg_pol
            .rw_paths
            .contains(&PathBuf::from("/run/user/1000")));

        let mut hard_pol = collect_vmm_landlock_policy(&ipc_inline);
        apply_audio_ipc_landlock_policy(&mut hard_pol, Some(dedicated_sock), true);
        assert!(hard_pol.unix_connect_paths.is_empty());
        assert!(!hard_pol
            .rw_paths
            .contains(&PathBuf::from("/run/user/1000/kido-audio/ipc")));

        // prepare_audio_ipc_landlock_policy pre-creates missing 0700 ipc/ dir before Landlock
        // so kido-vmm starting before kido-audio-worker pins a live directory FD, and rejects
        // overly permissive (0755) directories.
        {
            use std::os::unix::fs::PermissionsExt;
            let pre_root = std::env::temp_dir().join(format!(
                "kido-vmm-audio-ipc-precreate-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&pre_root);
            let pre_ipc_dir = pre_root.join("ipc");
            let pre_sock = pre_ipc_dir.join("kido-audio.sock");
            let mut pre_pol = collect_vmm_landlock_policy(&ipc_inline);
            prepare_audio_ipc_landlock_policy(&mut pre_pol, Some(&pre_sock), false).unwrap();
            assert!(pre_ipc_dir.is_dir());
            assert_eq!(
                std::fs::symlink_metadata(&pre_ipc_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert!(pre_pol.unix_connect_paths.contains(&pre_ipc_dir));

            // Overly permissive directory (0755) must fail closed.
            std::fs::set_permissions(&pre_ipc_dir, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let mut bad_pol = collect_vmm_landlock_policy(&ipc_inline);
            assert!(prepare_audio_ipc_landlock_policy(&mut bad_pol, Some(&pre_sock), false).is_err());
            let _ = std::fs::remove_dir_all(&pre_root);
        }

        // Extra-disk cap respects PCI_SLOT_VIRTIO_SOUND (23): 19 extra disks fit in slots 4..=22,
        // whereas 20 extra disks with --sound collide with slot 23.
        let mut ok_args = vec![
            "kido-vmm".to_string(),
            "--kernel".to_string(),
            "/tmp/kc".to_string(),
            "--sound".to_string(),
        ];
        for i in 0..19 {
            ok_args.push("--extra-disk".to_string());
            ok_args.push(format!("/tmp/d{i}.img"));
        }
        assert!(parse_args(ok_args.clone()).is_ok());
        ok_args.push("--extra-disk".to_string());
        ok_args.push("/tmp/d19.img".to_string());
        assert!(parse_args(ok_args).is_err());


        // Landlock audio rules derive strictly from resolved host_audio_active and never widen
        // collect_vmm_landlock_policy() directly (protecting x86_64 and hardened profiles).
        let base_pol = collect_vmm_landlock_policy(&sound_cfg);
        assert!(base_pol.device_ioctl_paths.is_empty());
        assert!(!base_pol.rw_paths.contains(&PathBuf::from("/dev/snd")));

        let tmp_snd = std::env::temp_dir().join(format!(
            "kido-vmm-test-dev-snd-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_snd);
        let mut active_pol = collect_vmm_landlock_policy(&sound_cfg);
        apply_host_audio_landlock_policy_with_dir(&mut active_pol, true, false, &tmp_snd);
        assert_eq!(active_pol.device_ioctl_paths, vec![tmp_snd.clone()]);
        assert!(!active_pol.rw_paths.contains(&tmp_snd));

        let mut hardened_pol = collect_vmm_landlock_policy(&sound_cfg);
        apply_host_audio_landlock_policy_with_dir(&mut hardened_pol, true, true, &tmp_snd);
        assert!(hardened_pol.device_ioctl_paths.is_empty());

        let mut inactive_pol = collect_vmm_landlock_policy(&sound_cfg);
        apply_host_audio_landlock_policy_with_dir(&mut inactive_pol, false, false, &tmp_snd);
        assert!(inactive_pol.device_ioctl_paths.is_empty());
        let _ = std::fs::remove_dir_all(&tmp_snd);
    }


    #[test]
    fn parse_usb_xhci_and_passthrough_flags() {
        let cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/Image", "--usb-xhci"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert!(cfg.usb_xhci);
        assert!(cfg.usb_passthrough.is_empty());

        let pt_res = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--usb-passthrough",
                "1050:0407",
                "--usb-passthrough=0403:6001:FT1A2B3C",
                "--usb-passthrough=1:5",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        #[cfg(target_os = "linux")]
        {
            let cfg_pt = pt_res.unwrap();
            assert!(cfg_pt.usb_xhci);
            assert_eq!(
                cfg_pt.usb_passthrough,
                vec![
                    UsbPassthroughSpec::VidPid {
                        vendor_id: 0x1050,
                        product_id: 0x0407,
                        serial: None,
                    },
                    UsbPassthroughSpec::VidPid {
                        vendor_id: 0x0403,
                        product_id: 0x6001,
                        serial: Some("FT1A2B3C".to_string()),
                    },
                    UsbPassthroughSpec::BusAddr { bus: 1, addr: 5 },
                ]
            );
            // Duplicate or overlapping bus:addr, vid:pid, and vid:pid:serial specs must be rejected.
            for (a, b) in [
                ("1:5", "1:5"),
                ("0403:6001:FT1A2B3C", "0403:6001:FT1A2B3C"),
                ("1050:0407", "1050:0407"),
                ("1050:0407", "1050:0407:SN1"),
                ("1050:0407:SN1", "1050:0407"),
            ] {
                assert!(parse_args(
                    [
                        "kido-vmm",
                        "--kernel",
                        "/tmp/Image",
                        &format!("--usb-passthrough={a}"),
                        &format!("--usb-passthrough={b}"),
                    ]
                    .iter()
                    .map(|s| s.to_string()),
                )
                .is_err());
            }
            // Hardened isolation must reject --usb-passthrough.
            assert!(parse_args(
                [
                    "kido-vmm",
                    "--kernel",
                    "/tmp/Image",
                    "--isolation=strict",
                    "--usb-passthrough=0403:6001:FT1A2B3C",
                ]
                .iter()
                .map(|s| s.to_string()),
            )
            .is_err());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(pt_res.is_err());
        }

        // Extra disks must not collide with PCI_SLOT_XHCI (24) when --usb-xhci is enabled.
        let mut too_many_disks = vec![
            "kido-vmm".to_string(),
            "--kernel".to_string(),
            "/tmp/Image".to_string(),
            "--usb-xhci".to_string(),
        ];
        for i in 0..21 {
            too_many_disks.push("--extra-disk".to_string());
            too_many_disks.push(format!("/tmp/disk{i}.img"));
        }
        assert!(parse_args(too_many_disks).is_err());

        // Invalid passthrough spec and --restore combination fail closed.
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/tmp/Image", "--usb-passthrough", "bad"]
                .iter()
                .map(|s| s.to_string()),
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--restore", "/tmp/snap", "--usb-xhci"]
                .iter()
                .map(|s| s.to_string()),
        )
        .is_err());

        // --usb-gamepad is opt-in and enables xHCI without turning on base --usb-xhci digitizer.
        let gp_cfg = parse_args(
            ["kido-vmm", "--kernel", "/tmp/Image", "--usb-gamepad"]
                .iter()
                .map(|s| s.to_string()),
        )
        .unwrap();
        assert!(!gp_cfg.usb_xhci);
        assert!(gp_cfg.usb_gamepad);
        assert!(gp_cfg.wants_usb_xhci());

        // --usb-xhci + --usb-gamepad can be combined cleanly.
        let both_cfg = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/tmp/Image",
                "--usb-xhci",
                "--usb-gamepad",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .unwrap();
        assert!(both_cfg.usb_xhci);
        assert!(both_cfg.usb_gamepad);
        assert!(both_cfg.wants_usb_xhci());

        // --usb-gamepad cannot be combined with --restore or --slot-wait, and reserves PCI_SLOT_XHCI.
        assert!(parse_args(
            ["kido-vmm", "--restore", "/tmp/snap", "--usb-gamepad"]
                .iter()
                .map(|s| s.to_string()),
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--slot-wait", "3", "--usb-gamepad"]
                .iter()
                .map(|s| s.to_string()),
        )
        .is_err());
        let mut too_many_gp_disks = vec![
            "kido-vmm".to_string(),
            "--kernel".to_string(),
            "/tmp/Image".to_string(),
            "--usb-gamepad".to_string(),
        ];
        for i in 0..21 {
            too_many_gp_disks.push("--extra-disk".to_string());
            too_many_gp_disks.push(format!("/tmp/gp_disk{i}.img"));
        }
        assert!(parse_args(too_many_gp_disks).is_err());
    }

    #[test]
    fn gpu_backend_cli_and_env_parsing() {
        assert_eq!(
            resolve_gpu_backend_config(None, None).unwrap(),
            ("auto".to_string(), false)
        );
        assert_eq!(
            resolve_gpu_backend_config(None, Some("   ")).unwrap(),
            ("auto".to_string(), false)
        );
        assert_eq!(
            resolve_gpu_backend_config(None, Some("vulkan:gpu0")).unwrap(),
            ("vulkan:gpu0".to_string(), false)
        );
        assert_eq!(
            resolve_gpu_backend_config(Some("metal"), Some("vulkan")).unwrap(),
            ("metal".to_string(), true)
        );
        assert!(resolve_gpu_backend_config(Some("bad-backend"), None).is_err());
        assert!(resolve_gpu_backend_config(None, Some("bad-backend")).is_err());


        let inline_null = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--gpu-backend=null",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(inline_null.gpu_backend, "null");
        assert!(inline_null.gpu_backend_explicit);

        let on_restore = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/tmp/snap",
                "--gpu-backend",
                "vulkan",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(on_restore.gpu_backend, "vulkan");
        assert!(on_restore.gpu_backend_explicit);

        let with_worker = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu-worker",
                "/usr/libexec/kido/kido-vk-worker",
                "--gpu-backend",
                "vulkan",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(with_worker.gpu_backend, "vulkan");
        assert!(with_worker.gpu_backend_explicit);


        let missing_gpu_or_restore = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu-backend",
                "vulkan",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap_err();
        assert!(
            missing_gpu_or_restore.contains("--gpu-backend requires --gpu or --restore"),
            "unexpected error: {missing_gpu_or_restore}"
        );

        let invalid = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--gpu-backend",
                "unknown-driver",
            ]
            .into_iter()
            .map(String::from),
        );
        assert!(invalid.is_err());
    }


    #[test]
    fn parse_apple_vma2_cold_boot_and_reject_restore_or_slot_wait() {
        #[cfg(not(target_arch = "aarch64"))]
        {
            let err = parse_args(
                [
                    "kido-vmm",
                    "--apple-vma2",
                    "--kernel",
                    "/tmp/kernelcache.release.vma2",
                    "--devicetree",
                    "/tmp/DeviceTree.vma2macosap.im4p",
                ]
                .iter()
                .map(|s| s.to_string()),
            )
            .unwrap_err();
            assert_eq!(err, "--apple-vma2 is supported on ARM64 hosts only");
        }
        #[cfg(target_arch = "aarch64")]
        {
            #[allow(unused_mut)]
            let mut argv = vec![
                "kido-vmm",
                "--apple-vma2",
                "--vma2-full-os",
                "--kernel",
                "/tmp/kernelcache.release.vma2",
                "--devicetree",
                "/tmp/DeviceTree.vma2macosap.im4p",
                "--trustcache",
                "/tmp/tc1.trustcache",
                "--vma2-nvram",
                "/tmp/nvram.bin",
                "--vma2-sip",
                "0x0",
                "--vma2-boot-uuid",
                "12345678-1234-4321-8765-123456789abc",
                "--vma2-preboot-uuid",
                "11111111-2222-3333-4444-555555555555",
                "--vma2-os-version",
                "26.3.91.0.0,0",
                "--gpu",
                "--web-display",
                "127.0.0.1:8090",
            ];
            #[cfg(target_os = "linux")]
            argv.extend(["--seamless-sock", "/run/kido-seamless.sock"]);
            let cfg = parse_args(argv.iter().map(|s| s.to_string())).unwrap();
            assert!(cfg.vma2.enabled);
            assert!(cfg.vma2.patch);
            assert!(cfg.vma2.full_os);
            assert_eq!(cfg.vma2.sip, Some(0x0));
            assert_eq!(
                cfg.vma2.boot_uuid.as_deref(),
                Some("12345678-1234-4321-8765-123456789ABC")
            );
            assert_eq!(
                cfg.vma2.preboot_uuid.as_deref(),
                Some("11111111-2222-3333-4444-555555555555")
            );
            assert_eq!(cfg.vma2.os_version.as_deref(), Some("26.3.91.0.0,0"));
            #[cfg(target_os = "linux")]
            assert_eq!(cfg.seamless_sock.as_deref(), Some("/run/kido-seamless.sock"));
            #[cfg(not(target_os = "linux"))]
            assert!(cfg.seamless_sock.is_none());
            assert_eq!(
                resolve_sound_slot_plan(
                    false,
                    cfg.audio,
                    cfg.vma2.enabled,
                    false,
                    false,
                    false,
                    cfg.isolation.is_hardened(),
                ),
                Some(AudioBackendMode::Auto)
            );

            let restore_err = parse_args(
                ["kido-vmm", "--apple-vma2", "--restore", "/tmp/snap"]
                    .iter()
                    .map(|s| s.to_string()),
            )
            .unwrap_err();
            assert_eq!(
                restore_err,
                "--apple-vma2 supports cold single-node boot only in this build"
            );

            let slot_err = parse_args(
                ["kido-vmm", "--apple-vma2", "--slot-wait", "5"]
                    .iter()
                    .map(|s| s.to_string()),
            )
            .unwrap_err();
            assert_eq!(
                slot_err,
                "--apple-vma2 supports cold single-node boot only in this build"
            );

            for bad in [
                vec!["kido-vmm", "--apple-vma2", "--kernel", "/tmp/kc"],
                vec!["kido-vmm", "--kernel", "/tmp/kc", "--devicetree", "/tmp/dt"],
                vec!["kido-vmm", "--kernel", "/tmp/kc", "--vma2-nvram", "/tmp/nv.bin"],
                vec!["kido-vmm", "--kernel", "/tmp/kc", "--seamless-sock", "/run/c.sock"],
                vec![
                    "kido-vmm",
                    "--kernel",
                    "/tmp/kc",
                    "--gpu",
                    "--seamless-sock",
                    "/run/c.sock",
                ],
                vec![
                    "kido-vmm",
                    "--kernel",
                    "/tmp/kc",
                    "--gpu",
                    "--web-display",
                    "127.0.0.1:8090",
                    "--slot-wait",
                    "5",
                    "--seamless-sock",
                    "/run/c.sock",
                ],
                vec![
                    "kido-vmm",
                    "--kernel",
                    "/tmp/kc",
                    "--gpu",
                    "--gpu-mode",
                    "compute",
                    "--seamless-sock",
                    "/run/c.sock",
                ],
                vec![
                    "kido-vmm",
                    "--restore",
                    "/tmp/snap",
                    "--gpu",
                    "--seamless-sock",
                    "/run/c.sock",
                ],
            ] {
                assert!(
                    parse_args(bad.iter().map(|s| s.to_string())).is_err(),
                    "expected invalid args to fail: {bad:?}"
                );
            }
        }
    }

    #[test]
    fn parse_thp_policy_flags_and_hugepages_interaction() {
        assert_eq!(
            crate::memory::ThpPolicy::resolve(None, None).unwrap(),
            crate::memory::ThpPolicy::Auto
        );
        if std::env::var_os(crate::memory::ENV_THP_POLICY).is_none() {
            let def =
                parse_args(["kido-vmm", "--kernel", "/k"].into_iter().map(String::from)).unwrap();
            assert_eq!(def.thp, crate::memory::ThpPolicy::Auto);
            assert!(!def.thp_explicit);
            assert!(!def.hugepages);
        }

        let always = parse_args(
            ["kido-vmm", "--kernel", "/k", "--thp", "always"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(always.thp, crate::memory::ThpPolicy::Always);
        assert!(always.thp_explicit);
        assert!(always.hugepages);

        let never = parse_args(
            ["kido-vmm", "--kernel", "/k", "--thp=never"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(never.thp, crate::memory::ThpPolicy::Never);
        assert!(never.thp_explicit);
        assert!(!never.hugepages);

        let legacy_hp = parse_args(
            ["kido-vmm", "--kernel", "/k", "--hugepages"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(legacy_hp.thp, crate::memory::ThpPolicy::Always);
        assert!(!legacy_hp.thp_explicit);
        assert!(legacy_hp.hugepages);

        let conflict = parse_args(
            ["kido-vmm", "--kernel", "/k", "--hugepages", "--thp", "never"]
                .into_iter()
                .map(String::from),
        );
        assert!(conflict.is_err());

        let invalid = parse_args(
            ["kido-vmm", "--kernel", "/k", "--thp", "bogus"]
                .into_iter()
                .map(String::from),
        );
        assert!(invalid.is_err());
    }

    #[test]
    fn parse_blk_workers_flags() {
        assert_eq!(
            crate::virtio::blk::BlkWorkerConfig::resolve(None, None).unwrap(),
            crate::virtio::blk::BlkWorkerConfig::AUTO
        );
        if std::env::var_os(crate::virtio::blk::ENV_BLK_WORKERS).is_none() {
            let def =
                parse_args(["kido-vmm", "--kernel", "/k"].into_iter().map(String::from)).unwrap();
            assert_eq!(def.blk_workers, crate::virtio::blk::BlkWorkerConfig::AUTO);
        }

        let sync = parse_args(
            ["kido-vmm", "--kernel", "/k", "--blk-workers", "0"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(
            sync.blk_workers,
            crate::virtio::blk::BlkWorkerConfig::fixed(0)
        );

        let fixed = parse_args(
            ["kido-vmm", "--kernel", "/k", "--blk-workers=8"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(
            fixed.blk_workers,
            crate::virtio::blk::BlkWorkerConfig::fixed(8)
        );

        assert!(parse_args(
            ["kido-vmm", "--kernel", "/k", "--blk-workers", "17"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/k", "--blk-workers", "nope"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn apply_slot_claim_preserves_env_thp_policy_when_hugepages_false() {
        let mut cfg = parse_args(
            ["kido-vmm", "--slot-wait", "3"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        cfg.thp = crate::memory::ThpPolicy::Never;
        cfg.thp_explicit = false;
        let claim = crate::slot::parse_slot_claim(
            "CLAIM\ndisk_base=/tmp/a/base.img\nhugepages=0\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env_full(&mut cfg, claim, None, false, Some("never")).unwrap();
        assert_eq!(cfg.thp, crate::memory::ThpPolicy::Never);

        let hp_claim = crate::slot::parse_slot_claim(
            "CLAIM\ndisk_base=/tmp/a/base.img\nhugepages=1\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env_full(&mut cfg, hp_claim, None, false, Some("never")).unwrap();
        assert_eq!(cfg.thp, crate::memory::ThpPolicy::Always);
    }

    #[test]
    fn parse_tso_and_ipa_granule_flags() {
        let def = parse_args(["kido-vmm", "--kernel", "/k"].into_iter().map(String::from)).unwrap();
        assert!(!def.tso);
        assert_eq!(def.ipa_granule, IpaGranule::Auto);
        assert_eq!(def.ipa_granule.as_str(), "auto");
        assert_eq!(def.ipa_granule.granule_bytes(), None);

        let g4k = parse_args(
            ["kido-vmm", "--kernel", "/k", "--tso", "--ipa-granule", "4k"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(g4k.tso);
        assert_eq!(g4k.ipa_granule, IpaGranule::Granule4K);
        assert_eq!(g4k.ipa_granule.as_str(), "4k");
        assert_eq!(g4k.ipa_granule.granule_bytes(), Some(4096));

        let g16k = parse_args(
            ["kido-vmm", "--kernel", "/k", "--ipa-granule=16KB"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(!g16k.tso);
        assert_eq!(g16k.ipa_granule, IpaGranule::Granule16K);
        assert_eq!(g16k.ipa_granule.as_str(), "16k");
        assert_eq!(g16k.ipa_granule.granule_bytes(), Some(16384));

        let slot = parse_args(
            [
                "kido-vmm",
                "--slot-wait",
                "3",
                "--tso",
                "--ipa-granule",
                "4096",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(slot.tso);
        assert_eq!(slot.ipa_granule, IpaGranule::Granule4K);

        let restore = parse_args(
            [
                "kido-vmm",
                "--restore",
                "/snap",
                "--tso",
                "--ipa-granule",
                "auto",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(restore.tso);
        assert_eq!(restore.ipa_granule, IpaGranule::Auto);

        assert!(parse_args(
            ["kido-vmm", "--kernel", "/k", "--ipa-granule", "64k"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/k", "--ipa-granule"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
    }

    #[test]
    fn parse_args_wayland_display_flags_and_validation() {
        let wl = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--wayland-display",
                "--wayland-output",
                "HDMI-A-2",
                "--wayland-fullscreen",
                "--wayland-size",
                "1920x1080",
            ]
            .into_iter()
            .map(String::from),
        )
        .expect("valid wayland display args");
        assert!(wl.wayland_display);
        assert!(wl.display_ipc.is_none());
        assert_eq!(wl.wayland_output.as_deref(), Some("HDMI-A-2"));
        assert!(wl.wayland_fullscreen);
        assert_eq!(wl.wayland_size, (1920, 1080));

        let ipc = parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--display-ipc",
                "/tmp/kido-wl.sock",
            ]
            .into_iter()
            .map(String::from),
        )
        .expect("valid display-ipc args");
        assert!(!ipc.wayland_display);
        assert_eq!(
            ipc.display_ipc.as_deref(),
            Some(Path::new("/tmp/kido-wl.sock"))
        );

        // --wayland-display requires --gpu.
        assert!(parse_args(
            ["kido-vmm", "--kernel", "/k", "--wayland-display"]
                .into_iter()
                .map(String::from)
        )
        .is_err());

        // --wayland-display and --display-ipc are mutually exclusive.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--wayland-display",
                "--display-ipc",
                "/tmp/kido-wl.sock",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());

        // --wayland-display cannot be combined with --web-display or --kms-display.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--wayland-display",
                "--web-display",
                "127.0.0.1:0",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--wayland-display",
                "--kms-display",
                "auto",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());

        // --wayland-output requires --wayland-display or --display-ipc.
        assert!(parse_args(
            [
                "kido-vmm",
                "--kernel",
                "/k",
                "--gpu",
                "--wayland-output",
                "HDMI-A-2",
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());
    }

    #[test]
    fn cli_parses_net_unix_rejects_conflicts_and_wires_landlock_and_slot_claim() {
        let base = |extra: &[&str]| {
            ["kido-vmm", "--kernel", "/k", "--initrd", "/i"]
                .iter()
                .chain(extra)
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        };
        let cfg = parse_args(base(&["--net-unix", "/run/proxy/net.sock"])).unwrap();
        assert_eq!(cfg.net_unix, Some(PathBuf::from("/run/proxy/net.sock")));
        assert!(!cfg.restrict);
        assert_eq!(
            resolve_egress_policy_with_env(&cfg, Some("standard"), false)
                .unwrap()
                .mode,
            crate::net::EgressMode::None
        );

        // Compatible with hardened isolation and --no-host-net.
        let hardened = parse_args(base(&[
            "--net-unix",
            "/run/proxy/net.sock",
            "--isolation",
            "strict",
            "--no-host-net",
        ]))
        .unwrap();
        assert_eq!(
            resolve_egress_policy_with_env(&hardened, None, true)
                .unwrap()
                .mode,
            crate::net::EgressMode::None
        );
        let ll = collect_vmm_landlock_policy(&hardened);
        assert!(
            ll.unix_connect_sockets
                .contains(&PathBuf::from("/run/proxy/net.sock")),
            "exact proxy socket must get ResolveUnixSocket Landlock rule: {:?}",
            ll.unix_connect_sockets
        );
        assert!(
            ll.unix_connect_paths.is_empty(),
            "parent directory must not be granted ResolveUnix: {:?}",
            ll.unix_connect_paths
        );

        // Rejects relative/traversal paths and conflicts with --restrict or --net-egress.
        assert!(parse_args(base(&["--net-unix", "net.sock"])).is_err());
        assert!(parse_args(base(&["--net-unix", "/run/../net.sock"])).is_err());
        assert!(parse_args(base(&["--net-unix", "/run/proxy/net.sock", "--restrict"])).is_err());
        assert!(parse_args(base(&[
            "--net-unix",
            "/run/proxy/net.sock",
            "--net-egress",
            "public-only",
        ]))
        .is_err());

        // Warm slot claim propagates net_unix cleanly under strict isolation too.
        let mut slot_cfg = parse_args(
            ["kido-vmm", "--slot-wait", "4", "--isolation", "strict"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        let claim = crate::slot::parse_slot_claim(
            "CLAIM\nwork_dir=/tmp/kido-slot-work\ndisk=disk.img\nnet_unix=/run/proxy/net.sock\nisolation=strict\nEND\n",
            1024,
        )
        .unwrap();
        apply_slot_claim_with_env(&mut slot_cfg, claim, None, true).unwrap();
        assert_eq!(
            slot_cfg.net_unix,
            Some(PathBuf::from("/run/proxy/net.sock"))
        );
        assert_eq!(slot_cfg.net_egress, None);
    }
}
