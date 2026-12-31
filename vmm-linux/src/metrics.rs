use crate::net::NetMetricsSnapshot;
use crate::virtio::blk::BlkMetricsSnapshot;

/// Returns a monotonic timestamp in nanoseconds (`CLOCK_BOOTTIME` on Linux so host
/// suspend intervals are included consistently with cgroup accounting; `CLOCK_MONOTONIC`
/// on other Unix targets).
pub fn monotonic_boottime_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    #[cfg(target_os = "linux")]
    let rc = {
        let r = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if r == 0 {
            0
        } else {
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };

    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

/// Per-snapshot timing measurement returned when recording a completed `SNAPSHOT*` RPC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotTimingSample {
    pub pause_us: u64,
    pub total_us: u64,
    pub durable: bool,
}

/// Tracks monotonic VM uptime, cumulative paused duration, and snapshot timing telemetry
/// across `PAUSE`/`SNAPSHOT*`/`RESUME` transitions.
#[derive(Debug, Clone, Copy)]
pub struct VmRuntimeClock {
    start_ns: u64,
    paused_accum_ns: u64,
    pause_started_ns: Option<u64>,
    last_pause_window_ns: u64,
    snapshot_count: u64,
    last_snapshot_durable: bool,
    last_snapshot_total_us: u64,
    last_snapshot_pause_us: u64,
    total_snapshot_us: u64,
}

impl VmRuntimeClock {
    pub fn new() -> Self {
        Self::with_start_ns(monotonic_boottime_ns())
    }

    pub fn with_start_ns(start_ns: u64) -> Self {
        Self {
            start_ns,
            paused_accum_ns: 0,
            pause_started_ns: None,
            last_pause_window_ns: 0,
            snapshot_count: 0,
            last_snapshot_durable: false,
            last_snapshot_total_us: 0,
            last_snapshot_pause_us: 0,
            total_snapshot_us: 0,
        }
    }

    pub fn on_pause(&mut self) {
        self.on_pause_at(monotonic_boottime_ns());
    }

    pub fn on_pause_at(&mut self, now_ns: u64) {
        if self.pause_started_ns.is_none() {
            self.pause_started_ns = Some(now_ns);
        }
    }

    pub fn on_resume(&mut self) {
        self.on_resume_at(monotonic_boottime_ns());
    }

    pub fn on_resume_at(&mut self, now_ns: u64) {
        if let Some(since) = self.pause_started_ns.take() {
            let window_ns = now_ns.saturating_sub(since);
            self.last_pause_window_ns = window_ns;
            self.paused_accum_ns = self.paused_accum_ns.saturating_add(window_ns);
        }
    }

    /// Records a completed snapshot persistence window `[start_ns, end_ns]` and returns
    /// microsecond timing telemetry (`pause_us` since `PAUSE` began, `total_us` for persist).
    pub fn record_snapshot_at(
        &mut self,
        start_ns: u64,
        end_ns: u64,
        durable: bool,
    ) -> SnapshotTimingSample {
        let total_us = end_ns.saturating_sub(start_ns) / 1_000;
        let pause_us = self
            .pause_started_ns
            .map(|since| end_ns.saturating_sub(since) / 1_000)
            .unwrap_or(total_us)
            .max(total_us);
        self.snapshot_count = self.snapshot_count.saturating_add(1);
        self.last_snapshot_durable = durable;
        self.last_snapshot_total_us = total_us;
        self.last_snapshot_pause_us = pause_us;
        self.total_snapshot_us = self.total_snapshot_us.saturating_add(total_us);
        SnapshotTimingSample {
            pause_us,
            total_us,
            durable,
        }
    }

    /// Formats a compact single-line JSON summary for the `SNAPSHOT_STATS` control RPC.
    pub fn format_snapshot_stats_json(&self) -> String {
        format!(
            "{{\"count\":{},\"last_durable\":{},\"last_total_us\":{},\"last_pause_us\":{},\"last_pause_window_us\":{},\"total_snapshot_us\":{}}}",
            self.snapshot_count,
            self.last_snapshot_durable,
            self.last_snapshot_total_us,
            self.last_snapshot_pause_us,
            self.last_pause_window_ns / 1_000,
            self.total_snapshot_us,
        )
    }

    /// Returns `(uptime_ns, paused_ns, is_paused)` at the current monotonic clock instant.
    pub fn snapshot(&self) -> (u64, u64, bool) {
        self.snapshot_at(monotonic_boottime_ns())
    }

    /// Returns `(uptime_ns, paused_ns, is_paused)` at `now_ns`.
    pub fn snapshot_at(&self, now_ns: u64) -> (u64, u64, bool) {
        let uptime_ns = now_ns.saturating_sub(self.start_ns);
        let in_flight_pause = self
            .pause_started_ns
            .map_or(0, |since| now_ns.saturating_sub(since));
        let paused_ns = self.paused_accum_ns.saturating_add(in_flight_pause);
        (uptime_ns, paused_ns, self.pause_started_ns.is_some())
    }
}

/// Formats a compact single-line JSON telemetry snapshot for the `control.sock` `METRICS` RPC.
pub fn format_vmm_metrics_json(
    uptime_ns: u64,
    paused_ns: u64,
    paused: bool,
    vcpus: u32,
    mem_alloc_bytes: u64,
    net: &NetMetricsSnapshot,
    blk: &BlkMetricsSnapshot,
) -> String {
    format!(
        "{{\"ok\":true,\"uptime_ns\":{uptime_ns},\"paused_ns\":{paused_ns},\"paused\":{paused},\"vcpus\":{vcpus},\"mem_alloc_bytes\":{mem_alloc_bytes},\"net\":{{\"tx_bytes_public\":{},\"rx_bytes_public\":{},\"tx_bytes_internal\":{},\"rx_bytes_internal\":{},\"inbound_tx_bytes\":{},\"inbound_rx_bytes\":{},\"tx_packets\":{},\"rx_packets\":{},\"blocked_conns\":{},\"dns_refused\":{},\"active_tcp\":{},\"active_udp\":{}}},\"blk\":{{\"read_bytes\":{},\"write_bytes\":{},\"cow3_allocated_bytes\":{},\"cow3_ram_bytes\":{},\"cow3_dirty_blocks\":{},\"cow3_disk_quota\":{}}}}}",
        net.tx_bytes_public,
        net.rx_bytes_public,
        net.tx_bytes_internal,
        net.rx_bytes_internal,
        net.inbound_tx_bytes,
        net.inbound_rx_bytes,
        net.tx_packets,
        net.rx_packets,
        net.blocked_conns,
        net.dns_refused,
        net.active_tcp,
        net.active_udp,
        blk.read_bytes,
        blk.write_bytes,
        blk.cow3_allocated_bytes,
        blk.cow3_ram_bytes,
        blk.cow3_dirty_blocks,
        blk.cow3_disk_quota,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_clock_accumulates_multiple_pause_resume_windows() {
        let mut clk = VmRuntimeClock::with_start_ns(1_000);
        assert_eq!(clk.snapshot_at(1_500), (500, 0, false));

        // First pause window: [2000, 3200] = 1200 ns.
        clk.on_pause_at(2_000);
        // Repeated pause is idempotent.
        clk.on_pause_at(2_500);
        assert_eq!(clk.snapshot_at(2_800), (1_800, 800, true));
        clk.on_resume_at(3_200);
        // Repeated resume is idempotent.
        clk.on_resume_at(3_500);
        assert_eq!(clk.snapshot_at(4_000), (3_000, 1_200, false));

        // Second pause window: [5000, ...] currently paused at 5750 -> 1200 + 750 = 1950 ns.
        clk.on_pause_at(5_000);
        assert_eq!(clk.snapshot_at(5_750), (4_750, 1_950, true));
        clk.on_resume_at(6_000);
        assert_eq!(clk.snapshot_at(7_000), (6_000, 2_200, false));
    }

    #[test]
    fn metrics_json_is_single_line_and_contains_all_fields() {
        let net = NetMetricsSnapshot {
            tx_bytes_public: 101,
            rx_bytes_public: 202,
            tx_bytes_internal: 303,
            rx_bytes_internal: 404,
            inbound_tx_bytes: 505,
            inbound_rx_bytes: 606,
            tx_packets: 7,
            rx_packets: 8,
            blocked_conns: 9,
            dns_refused: 10,
            active_tcp: 11,
            active_udp: 12,
        };
        let blk = BlkMetricsSnapshot {
            read_bytes: 4096,
            write_bytes: 8192,
            cow3_allocated_bytes: 16384,
            cow3_ram_bytes: 12288,
            cow3_dirty_blocks: 3,
            cow3_disk_quota: 1_073_741_824,
        };
        let json = format_vmm_metrics_json(987_654_321, 123_456, true, 4, 536_870_912, &net, &blk);
        assert!(!json.contains('\n') && !json.contains('\r'));
        assert!(json.is_ascii());
        let expected = concat!(
            "{\"ok\":true,\"uptime_ns\":987654321,\"paused_ns\":123456,\"paused\":true,",
            "\"vcpus\":4,\"mem_alloc_bytes\":536870912,",
            "\"net\":{\"tx_bytes_public\":101,\"rx_bytes_public\":202,",
            "\"tx_bytes_internal\":303,\"rx_bytes_internal\":404,",
            "\"inbound_tx_bytes\":505,\"inbound_rx_bytes\":606,",
            "\"tx_packets\":7,\"rx_packets\":8,\"blocked_conns\":9,",
            "\"dns_refused\":10,\"active_tcp\":11,\"active_udp\":12},",
            "\"blk\":{\"read_bytes\":4096,\"write_bytes\":8192,",
            "\"cow3_allocated_bytes\":16384,\"cow3_ram_bytes\":12288,",
            "\"cow3_dirty_blocks\":3,\"cow3_disk_quota\":1073741824}}"
        );
        assert_eq!(json, expected);
    }

    #[test]
    fn monotonic_boottime_is_non_decreasing() {
        let a = monotonic_boottime_ns();
        let b = monotonic_boottime_ns();
        assert!(b >= a);
    }

    #[test]
    fn snapshot_timing_records_pause_and_total_microseconds() {
        let mut clk = VmRuntimeClock::with_start_ns(1_000_000);
        clk.on_pause_at(2_000_000);
        let sample = clk.record_snapshot_at(2_500_000, 4_250_000, false);
        assert_eq!(sample.total_us, 1_750);
        assert_eq!(sample.pause_us, 2_250);
        assert!(!sample.durable);
        clk.on_resume_at(4_500_000);

        let stats = clk.format_snapshot_stats_json();
        assert_eq!(
            stats,
            "{\"count\":1,\"last_durable\":false,\"last_total_us\":1750,\"last_pause_us\":2250,\"last_pause_window_us\":2500,\"total_snapshot_us\":1750}"
        );
    }
}
