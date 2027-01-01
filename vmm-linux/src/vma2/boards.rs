//! Declarative ARM64 Linux board quirk profiles for single-node `vma2` boots.
//!
//! Core KVM, ADT, and timebase logic stays hardware-agnostic and relies on
//! dynamic runtime probing (`CNTFRQ_EL0`, `ID_AA64*_EL1`, GIC version, and
//! Linux sysfs topology). This table captures known ARM64 boards and SoCs as
//! small static data entries so boot diagnostics can surface board-specific
//! pinning, firmware, or EL1-shim guidance and community contributors can add
//! new boards without modifying core VMM code.

use std::fs;
use std::path::Path;

/// Recommended CPU pinning behavior for a known ARM64 board.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecommendedPinPolicy {
    /// Homogeneous SoC: default kernel scheduling is fine.
    Any,
    /// Heterogeneous big.LITTLE SoC where CPU 0 is a P-core or shared IRQ core:
    /// prefer `--pin-cpus auto` so CPU 0 and E-cores stay free for host IRQs
    /// and GPU/display workers.
    AutoReserveHostCore,
}

/// Static data entry describing a known ARM64 Linux host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardQuirk {
    /// Short stable identifier used in boot logs and diagnostics.
    pub id: &'static str,
    /// Human-readable board or platform family label.
    pub label: &'static str,
    /// Case-insensitive substrings matched against DT compatible/model or DMI product/board.
    pub match_tokens: &'static [&'static str],
    /// Typical architectural counter frequency (`CNTFRQ_EL0`) in Hz, if known.
    pub typical_cntfrq_hz: Option<u64>,
    /// Whether the SoC exposes hardware ARMv8.3 Pointer Authentication (`FEAT_PAuth`).
    pub expects_hw_pauth: bool,
    /// Recommended vCPU pinning strategy for responsive desktop and GPU workloads.
    pub pin_policy: RecommendedPinPolicy,
    /// Recommended guest vCPU count for optimal host/guest balance, if applicable.
    pub recommended_vcpus: Option<usize>,
    /// Short operator note printed during cold boot when matched.
    pub note: &'static str,
}

/// Known ARM64 Linux board quirk entries.
///
/// Community contributors can add a new ARM64 SBC or workstation by appending a
/// data entry here; see `CONTRIBUTING.md` for required `kido-probe --json` fields.
pub const BOARD_QUIRKS: &[BoardQuirk] = &[
    BoardQuirk {
        id: "cix-cd8180-orion-o6",
        label: "Radxa Orion O6 (CIX P1 CD8180)",
        match_tokens: &["orion o6", "radxa,orion-o6"],
        typical_cntfrq_hz: Some(1_000_000_000),
        expects_hw_pauth: true,
        pin_policy: RecommendedPinPolicy::AutoReserveHostCore,
        recommended_vcpus: Some(7),
        note: "1 GHz CNTFRQ auto-scaled to 24 MHz; use --cpus 7 --pin-cpus auto on 8P+4E to reserve CPU 0 and E-cores for host I/O and GPU worker",
    },
    BoardQuirk {
        id: "cix-cd8180-orange-pi-6-plus",
        label: "Orange Pi 6 Plus (CIX P1 CD8180)",
        match_tokens: &["orangepi 6 plus", "orange pi 6 plus", "cix,phecda", "cix phecda", "cd8180"],
        typical_cntfrq_hz: Some(1_000_000_000),
        expects_hw_pauth: true,
        pin_policy: RecommendedPinPolicy::AutoReserveHostCore,
        recommended_vcpus: Some(7),
        note: "1 GHz CNTFRQ auto-scaled to 24 MHz; use --cpus 7 --pin-cpus auto on 8P+4E so CPU 0 and E-cores stay free for host IRQs and kido-vk-worker",
    },
    BoardQuirk {
        id: "bcm2712-rpi5",
        label: "Raspberry Pi 5 / CM5 (Broadcom BCM2712)",
        match_tokens: &["raspberry pi 5", "raspberry pi compute module 5", "brcm,bcm2712"],
        typical_cntfrq_hz: Some(54_000_000),
        expects_hw_pauth: false,
        pin_policy: RecommendedPinPolicy::Any,
        recommended_vcpus: Some(4),
        note: "54 MHz CNTFRQ auto-scaled to 24 MHz; ARMv8.2 Cortex-A76 lacks PAuth so build el1_shim from vmm-linux/vma2-xlate/el1_shim and pass --vma2-el1-shim",
    },
    BoardQuirk {
        id: "apple-silicon-asahi",
        label: "Apple Silicon Linux (Asahi KVM)",
        match_tokens: &["apple,t81", "apple,t60", "apple,j", "asahi"],
        typical_cntfrq_hz: Some(24_000_000),
        expects_hw_pauth: true,
        pin_policy: RecommendedPinPolicy::AutoReserveHostCore,
        recommended_vcpus: None,
        note: "native 24 MHz CNTFRQ and hardware PAuth with 16 KiB host pages; --pin-cpus auto keeps P-core guest vCPUs separate from host I/O",
    },
];

/// Probe strings collected from Linux DeviceTree and DMI sysfs nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostBoardFingerprint {
    pub dt_model: Option<String>,
    pub dt_compatible: Vec<String>,
    pub dmi_product: Option<String>,
    pub dmi_board: Option<String>,
}

fn read_nul_strings(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read(path) else {
        return Vec::new();
    };
    raw.split(|&b| b == 0)
        .filter_map(|part| std::str::from_utf8(part).ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn read_first_string(path: &Path) -> Option<String> {
    read_nul_strings(path).into_iter().next()
}

impl HostBoardFingerprint {
    pub fn probe_at(root: &Path) -> Self {
        Self {
            dt_model: read_first_string(&root.join("proc/device-tree/model")),
            dt_compatible: read_nul_strings(&root.join("proc/device-tree/compatible")),
            dmi_product: read_first_string(&root.join("sys/devices/virtual/dmi/id/product_name")),
            dmi_board: read_first_string(&root.join("sys/devices/virtual/dmi/id/board_name")),
        }
    }

    pub fn probe() -> Self {
        Self::probe_at(Path::new("/"))
    }

    fn haystacks(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref s) = self.dt_model {
            out.push(s.to_ascii_lowercase());
        }
        for s in &self.dt_compatible {
            out.push(s.to_ascii_lowercase());
        }
        if let Some(ref s) = self.dmi_product {
            out.push(s.to_ascii_lowercase());
        }
        if let Some(ref s) = self.dmi_board {
            out.push(s.to_ascii_lowercase());
        }
        out
    }
}

/// Matches a host board fingerprint against [`BOARD_QUIRKS`].
pub fn match_board_quirk(fp: &HostBoardFingerprint) -> Option<&'static BoardQuirk> {
    let haystacks = fp.haystacks();
    if haystacks.is_empty() {
        return None;
    }
    BOARD_QUIRKS.iter().find(|entry| {
        entry.match_tokens.iter().any(|tok| {
            let needle = tok.to_ascii_lowercase();
            haystacks.iter().any(|h| h.contains(&needle))
        })
    })
}

/// Convenience helper probing the running host filesystem for a known board entry.
pub fn detect_host_board_quirk() -> Option<&'static BoardQuirk> {
    match_board_quirk(&HostBoardFingerprint::probe())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn board_quirk_table_matches_known_arm64_hosts_and_ignores_unknown() {
        let orion = HostBoardFingerprint {
            dt_compatible: vec!["radxa,orion-o6".to_string(), "cix,phecda".to_string()],
            ..Default::default()
        };
        let matched = match_board_quirk(&orion).expect("expected Radxa Orion O6 match");
        assert_eq!(matched.id, "cix-cd8180-orion-o6");

        let cix_board = HostBoardFingerprint {
            dmi_product: Some("CIX Phecda Board".to_string()),
            ..Default::default()
        };
        let matched = match_board_quirk(&cix_board).expect("expected CIX CD8180 match");
        assert_eq!(matched.id, "cix-cd8180-orange-pi-6-plus");
        assert_eq!(matched.typical_cntfrq_hz, Some(1_000_000_000));
        assert_eq!(matched.recommended_vcpus, Some(7));
        assert_eq!(matched.pin_policy, RecommendedPinPolicy::AutoReserveHostCore);

        let rpi5 = HostBoardFingerprint {
            dt_model: Some("Raspberry Pi 5 Model B Rev 1.1".to_string()),
            dt_compatible: vec!["raspberrypi,5-model-b".to_string(), "brcm,bcm2712".to_string()],
            ..Default::default()
        };
        let matched = match_board_quirk(&rpi5).expect("expected RPi5 match");
        assert_eq!(matched.id, "bcm2712-rpi5");
        assert!(!matched.expects_hw_pauth);
        assert_eq!(matched.typical_cntfrq_hz, Some(54_000_000));

        let asahi = HostBoardFingerprint {
            dt_compatible: vec!["apple,j413".to_string(), "apple,t8112".to_string()],
            ..Default::default()
        };
        let matched = match_board_quirk(&asahi).expect("expected Asahi match");
        assert_eq!(matched.id, "apple-silicon-asahi");
        assert_eq!(matched.typical_cntfrq_hz, Some(24_000_000));

        let unknown = HostBoardFingerprint {
            dt_model: Some("Generic ARM64 Eval Board".to_string()),
            ..Default::default()
        };
        assert!(match_board_quirk(&unknown).is_none());
    }

    #[test]
    fn board_quirk_entries_have_unique_ids_and_non_empty_tokens() {
        let mut seen = std::collections::HashSet::new();
        for q in BOARD_QUIRKS {
            assert!(seen.insert(q.id), "duplicate board quirk id '{}'", q.id);
            assert!(!q.label.is_empty());
            assert!(!q.match_tokens.is_empty());
            assert!(!q.note.is_empty());
        }
    }
}
