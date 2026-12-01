#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for the agent rollout benchmark harness, metric parsers, and SVG chart generator."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

BENCH_DIR = pathlib.Path(__file__).resolve().parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import render_charts as charts  # noqa: E402
import run_agent_rollout_bench as bench  # noqa: E402


SAMPLE_MEMINFO = """MemTotal:       94371840 kB
MemFree:        80000000 kB
MemAvailable:   88000000 kB
Buffers:          524288 kB
Cached:          4194304 kB
SReclaimable:     524288 kB
"""

SAMPLE_SMAPS_ROLLUP = """55b2c0000000-7ffd00000000 ---p 00000000 00:00 0 [rollup]
Rss:               36864 kB
Pss:                3072 kB
Shared_Clean:      34816 kB
Shared_Dirty:          0 kB
Private_Clean:       512 kB
Private_Dirty:      1536 kB
"""

SAMPLE_SMAPS_STRICT = """55b2c0000000-55b2c0100000 r-xp 00000000 fd:01 123 /usr/local/bin/kido-vmm
Size:               1024 kB
Rss:                 512 kB
Pss:                 256 kB
Private_Dirty:         0 kB
VmFlags: rd ex mr mw me dw
7f1000000000-7f1020000000 rw-p 00000000 00:00 0
Size:             524288 kB
Rss:               81920 kB
Pss:               81920 kB
Private_Dirty:     81920 kB
VmFlags: rd wr mr mw me nr wf dd sd nh
"""

SAMPLE_SMAPS_STANDARD = """7f1000000000-7f1020000000 rw-p 00000000 00:00 0 /tmp/kido/snapshots/snap/ram.bin
Size:             524288 kB
Rss:               34816 kB
Pss:               17408 kB
Private_Dirty:      3200 kB
VmFlags: rd wr mr mw me ac sd nh
"""

SAMPLE_PROC_STATUS = """Name:	kido-vmm
NoNewPrivs:	1
CoreDumping:	0
Speculation_Store_Bypass:	thread force mitigated
SpeculationIndirectBranch:	conditional force disabled
"""

SAMPLE_VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               100000.
Pages active:                             200000.
Pages inactive:                            50000.
Pages speculative:                         10000.
Pages purgeable:                            4000.
Pages wired down:                          80000.
Pages occupied by compressor:              20000.
"""


def make_synthetic_report(label: str, os_name: str, arch: str, backend: str) -> dict:
    is_linux = os_name.lower() == "linux"
    return {
        "schema": bench.SCHEMA_VERSION,
        "timestamp_utc": "2026-12-02T00:00:00+00:00",
        "host": {
            "label": label,
            "os": os_name,
            "arch": arch,
            "kernel": "6.12.0",
            "cpu_model": f"Generic {arch} CPU",
            "cpus": 16,
            "mem_total_mib": 65536.0,
            "backend": backend,
            "kido_version": "0.7.0",
            "target": f"{os_name.lower()}/{arch}",
        },
        "config": {
            "image": "alpine:3.21",
            "memory_mb": 512,
            "cpus": 2,
            "pool_size": 32,
            "workloads": ["burst", "agent", "cow3", "strict"],
            "burst_sizes": [16, 64, 128],
            "agent_branches": [16],
            "chain_depth": 50,
        },
        "workloads": {
            "burst_fanout": {
                "guest_mem_mib": 512,
                "guest_cpus": 2,
                "pool_size": 32,
                "single_warm_fork": {
                    "daemon_ms": {"n": 10, "min": 5.1, "p50": 6.0, "p95": 7.2, "p99": 7.5, "mean": 6.1, "max": 7.6},
                    "wall_ms": {"n": 10, "min": 5.3, "p50": 6.2, "p95": 7.4, "p99": 7.7, "mean": 6.3, "max": 7.8},
                },
                "runs": [
                    {
                        "count": 16,
                        "guest_mem_mib": 512,
                        "logical_ram_mib": 8192.0,
                        "logical_ram_gib": 8.0,
                        "fork_wall_ms": 95.4,
                        "ms_per_vm": 5.96,
                        "vms_per_sec": 167.71,
                        "verify_wall_ms": 140.2,
                        "exec_pass": 16,
                        "unique_urandom": 16,
                        "all_passed": True,
                        "memory_pre_exec": {"physical_mib": 78.5, "rss_mib": 640.0},
                        "memory_post_exec": {"physical_mib": 112.0, "rss_mib": 720.0},
                        "cow_ratio_pre_exec": 104.36,
                        "cow_ratio_post_exec": 73.14,
                        "destroy_ms": 210.0,
                    },
                    {
                        "count": 64,
                        "guest_mem_mib": 512,
                        "logical_ram_mib": 32768.0,
                        "logical_ram_gib": 32.0,
                        "fork_wall_ms": 384.0,
                        "ms_per_vm": 6.0,
                        "vms_per_sec": 166.67,
                        "verify_wall_ms": 420.5,
                        "exec_pass": 64,
                        "unique_urandom": 64,
                        "all_passed": True,
                        "memory_pre_exec": {"physical_mib": 210.0, "rss_mib": 2400.0},
                        "memory_post_exec": {"physical_mib": 310.0, "rss_mib": 2700.0},
                        "cow_ratio_pre_exec": 156.04,
                        "cow_ratio_post_exec": 105.7,
                        "destroy_ms": 840.0,
                    },
                ],
            },
            "coding_agent_tree": {
                "toolchain": "git+python3+sqlite3",
                "base_boot_ms": 1200.0,
                "repo_seed_ms": 2400.0,
                "snapshot_ms": 72.0,
                "runs": [
                    {
                        "branches": 16,
                        "toolchain": "git+python3+sqlite3",
                        "fork_wall_ms": 96.0,
                        "exec_wall_ms": 310.5,
                        "end_to_end_ms": 406.5,
                        "ms_per_branch": 25.41,
                        "branches_per_sec": 39.36,
                        "distinct_commits": 16,
                        "distinct_urandom": 16,
                        "expected_pass_branches": 12,
                        "expected_fail_branches": 4,
                        "actual_pass_branches": 12,
                        "verdict_matches": 16,
                        "sibling_leak_count": 0,
                        "sqlite_isolated": True,
                        "isolation_verified": True,
                        "memory": {"physical_mib": 148.0},
                        "cow_ratio": 55.35,
                        "destroy_ms": 220.0,
                    }
                ],
            },
            "cow3_deep_chain": {
                "depth": 50,
                "depth_points": [
                    {"depth": d, "snapshot_ms": 48.0 + (d % 3), "fork_daemon_ms": 8.0 + (d % 4) * 0.2, "fork_wall_ms": 8.4}
                    for d in range(1, 51)
                ],
                "early_window_p50_ms": 8.2,
                "late_window_p50_ms": 8.2,
                "depth_drift_pct": 0.0,
                "intermediate_deletes": {
                    "count": 48,
                    "latency_ms": {"n": 48, "min": 4.2, "p50": 5.1, "p95": 6.4, "p99": 7.0, "mean": 5.2, "max": 7.2},
                },
                "inspect_before": {"segment_bytes": 16 * 1048576, "segment_count": 16, "snapshot_count": 50},
                "inspect_after": {"segment_bytes": 3 * 1048576, "segment_count": 3, "snapshot_count": 2},
                "total_reclaimed_bytes": 13 * 1048576,
                "total_reclaimed_pct": 81.25,
                "post_compact_markers_verified": 51,
                "post_compact_integrity_ok": True,
            },
            "isolation_comparison": {
                "samples": 5,
                "standard_fork": {
                    "daemon_ms": {"n": 5, "min": 6.0, "p50": 6.4, "p95": 7.1, "p99": 7.2, "mean": 6.5, "max": 7.3},
                    "wall_ms": {"n": 5, "min": 6.3, "p50": 6.8, "p95": 7.5, "p99": 7.6, "mean": 6.9, "max": 7.7},
                },
                "strict_fork": {
                    "daemon_ms": {"n": 5, "min": 780.0, "p50": 810.0, "p95": 840.0, "p99": 850.0, "mean": 812.0, "max": 855.0},
                    "wall_ms": {"n": 5, "min": 785.0, "p50": 815.0, "p95": 845.0, "p99": 855.0, "mean": 817.0, "max": 860.0},
                },
                "two_vm_memory": {
                    "standard": {"physical_mib": 42.0},
                    "strict": {"physical_mib": 168.0},
                },
                "linux_hardening": {
                    "strict_vm1": {
                        "privileged_probe": is_linux,
                        "non_root_maps_eacces": False,
                        "smaps": {
                            "ram_bin_vmas": 0,
                            "guest_vma": {"rss_eq_pss": True, "rss_kib": 81920, "pss_kib": 81920},
                        } if is_linux else {},
                        "sched_core": {"supported": is_linux, "cookie_hex": "0x000000001234abcd", "nonzero": True},
                    },
                    "strict_vm2": {
                        "sched_core": {"supported": is_linux, "cookie_hex": "0x000000005678ef01", "nonzero": True},
                    },
                    "sched_core_distinct": is_linux,
                },
                "ssrf_egress": {
                    "all_refused": True,
                    "probes": [
                        {"name": "cloud_imds", "target": "169.254.169.254:80", "elapsed_ms": 18.0, "refused": True},
                        {"name": "rfc1918_private", "target": "10.0.0.1:80", "elapsed_ms": 15.0, "refused": True},
                        {"name": "rfc5737_testnet", "target": "192.0.2.1:80", "elapsed_ms": 14.0, "refused": True},
                    ],
                },
                "strict_encrypted_arena": {
                    "encrypted": True,
                    "dedup_offline": False,
                    "master_key_mode": "600",
                    "master_key_bytes": 32,
                    "scanned_files": 5,
                    "plaintext_hits": 0,
                    "verified": True,
                },
            },
        },
    }


class MetricMathTests(unittest.TestCase):
    def test_percentile_and_summary(self) -> None:
        self.assertEqual(bench.percentile([], 50.0), 0.0)
        self.assertEqual(bench.percentile([42.0], 99.0), 42.0)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0], 50.0), 25.0)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0], 95.0), 38.5)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0, 30.0, 40.0], 99.0), 39.7)

        s = bench.summarize_ms([12.0, 10.0, 14.0, 16.0, 18.0])
        self.assertEqual(s["n"], 5)
        self.assertEqual(s["min"], 10.0)
        self.assertEqual(s["p50"], 14.0)
        self.assertEqual(s["max"], 18.0)
        self.assertEqual(s["mean"], 14.0)

    def test_cow_ratio_and_throughput_and_reclaim(self) -> None:
        self.assertEqual(bench.compute_cow_ratio(65536.0, 371.39), 176.46)
        self.assertEqual(bench.compute_cow_ratio(65536.0, 0.0), 0.0)
        self.assertEqual(bench.compute_cow_ratio(float("nan"), 10.0), 0.0)
        self.assertEqual(bench.compute_cow_ratio(float("inf"), 10.0), 0.0)
        self.assertEqual(bench.compute_vms_per_sec(128, 914.27), 140.0)
        self.assertEqual(bench.compute_vms_per_sec(128, 0.0), 0.0)
        self.assertEqual(bench.compute_vms_per_sec(128, float("nan")), 0.0)
        self.assertEqual(bench.compute_reclaim_pct(16_000_000, 4_000_000), 75.0)
        self.assertEqual(bench.compute_reclaim_pct(0, 0), 0.0)
        self.assertEqual(bench.compute_depth_drift_pct(10.0, 10.5), 5.0)
        self.assertEqual(bench.compute_depth_drift_pct(10.0, 9.0), -10.0)
        self.assertEqual(bench.compute_depth_drift_pct(float("nan"), 10.0), 0.0)

    def test_resolve_burst_sizes_and_positive_list(self) -> None:
        self.assertEqual(bench.resolve_burst_sizes(None, None), [16, 64, 128, 256])
        self.assertEqual(bench.resolve_burst_sizes(None, 64), [16, 64])
        self.assertEqual(bench.resolve_burst_sizes(None, 512), [16, 64, 128, 256, 512])
        self.assertEqual(bench.resolve_burst_sizes("32, 16, 64, 16", 64), [16, 32, 64])
        self.assertEqual(bench.resolve_burst_sizes("16,64,128", 32), [16])
        with self.assertRaises(ValueError):
            bench.resolve_burst_sizes(",", None)
        with self.assertRaises(ValueError):
            bench.resolve_burst_sizes("0,16", None)
        with self.assertRaises(ValueError):
            bench.resolve_burst_sizes(None, 0)

        self.assertEqual(bench.parse_positive_int_list("16, 32, 16", "--agent-branches"), [16, 32])
        with self.assertRaises(ValueError):
            bench.parse_positive_int_list(",", "--agent-branches")
        with self.assertRaises(ValueError):
            bench.parse_positive_int_list("-4", "--agent-branches")

    def test_embedded_python_helpers_parse_cleanly_and_suffix_allowlist(self) -> None:
        for name, src in (
            ("SUDO_READ_PROC_HELPER", bench.SUDO_READ_PROC_HELPER),
            ("SUDO_PROBE_HARDENING_HELPER", bench.SUDO_PROBE_HARDENING_HELPER),
            ("AGENT_BRANCH_PY", bench.AGENT_BRANCH_PY),
            ("REPO_CALC_PY", bench.REPO_CALC_PY),
            ("REPO_TEST_CALC_PY", bench.REPO_TEST_CALC_PY),
        ):
            ast.parse(src, filename=name)
        with self.assertRaises(ValueError):
            bench._read_linux_proc_files_sudo([1], "../environ")

    def test_daemon_socket_path_hash_fallback(self) -> None:
        short = bench.daemon_socket_path("/tmp/kido-short")
        self.assertEqual(short, "/tmp/kido-short/kido-d.sock")
        long_home = "/tmp/" + ("a" * 110)
        hashed = bench.daemon_socket_path(long_home)
        self.assertLess(len(hashed.encode("utf-8")), bench.MAX_SOCK_PATH)
        self.assertTrue(hashed.endswith(".sock"))


class TelemetryParserTests(unittest.TestCase):
    def test_meminfo_and_smaps_parsers(self) -> None:
        info = bench.parse_meminfo_text(SAMPLE_MEMINFO)
        self.assertEqual(info["MemTotal"], 94371840)
        used = bench.linux_used_mib_from_meminfo(info)
        self.assertEqual(used["total_mib"], 92160.0)
        self.assertEqual(used["avail_used_mib"], 6222.5)
        self.assertEqual(used["free_used_mib"], 8915.0)

        rollup = bench.parse_smaps_rollup_text(SAMPLE_SMAPS_ROLLUP)
        self.assertEqual(rollup["Rss"], 36864)
        self.assertEqual(rollup["Pss"], 3072)
        self.assertEqual(rollup["Private_Dirty"], 1536)

    def test_smaps_guest_vma_strict_vs_standard(self) -> None:
        strict_parsed = bench.parse_smaps_guest_vma(SAMPLE_SMAPS_STRICT)
        self.assertEqual(strict_parsed["ram_bin_vmas"], 0)
        gvma = strict_parsed["guest_vma"]
        self.assertIsNotNone(gvma)
        self.assertTrue(gvma["rss_eq_pss"])
        self.assertIn("dd", gvma["vm_flags"])
        self.assertIn("wf", gvma["vm_flags"])

        std_parsed = bench.parse_smaps_guest_vma(SAMPLE_SMAPS_STANDARD)
        self.assertEqual(std_parsed["ram_bin_vmas"], 1)
        self.assertFalse(std_parsed["guest_vma"]["rss_eq_pss"])

        status = bench.parse_proc_status_text(SAMPLE_PROC_STATUS)
        self.assertEqual(status["NoNewPrivs"], "1")
        self.assertEqual(status["Speculation_Store_Bypass"], "thread force mitigated")

        rss_status = bench.parse_proc_status_rss_kib(
            "VmRSS:\t   40960 kB\nRssAnon:\t    3072 kB\nRssFile:\t   37888 kB\nRssShmem:\t       0 kB\n"
        )
        self.assertEqual(rss_status["VmRSS"], 40960)
        self.assertEqual(rss_status["RssAnon"], 3072)
        self.assertEqual(rss_status["RssFile"], 37888)
        self.assertEqual(
            bench.count_ram_bin_vmas_in_maps(
                "7f00-7f20 rw-p 0000 00:00 0 /tmp/s/ram.bin\n"
                "7f20-7f25 rw-p 0000 00:00 0 /tmp/ram.bin/other.so\n"
                "7f30-7f40 rw-p 0000 00:00 0\n"
            ),
            1,
        )
        self.assertEqual(bench.count_ram_bin_vmas_in_maps("7f30-7f40 rw-p 0000 00:00 0\n"), 0)

    def test_macos_vm_stat_and_footprint_parsers(self) -> None:
        vm = bench.parse_macos_vm_stat_text(SAMPLE_VM_STAT)
        self.assertEqual(vm["page_size"], 16384.0)
        self.assertGreater(vm["available_mib"], 2000.0)

        fp = bench.parse_macos_footprint_json(
            {
                "total footprint": 120 * 1024 * 1024,
                "processes": [
                    {"footprint": 60 * 1024 * 1024, "auxiliary": {"phys_footprint": 48 * 1024 * 1024}},
                    {"footprint": 64 * 1024 * 1024, "auxiliary": {"phys_footprint": 52 * 1024 * 1024}},
                ],
            }
        )
        self.assertEqual(fp["process_count"], 2)
        self.assertEqual(fp["dedup_footprint_mib"], 120.0)
        self.assertEqual(fp["sum_phys_footprint_mib"], 100.0)
        self.assertEqual(fp["per_vm_phys_footprint_mib"]["p50"], 50.0)


class ChartGeneratorTests(unittest.TestCase):
    NON_FINITE_RE = re.compile(r"\b(nan|inf|infinity)\b", re.IGNORECASE)

    def test_render_all_charts_dark_and_light_valid_xml(self) -> None:
        reports = [
            make_synthetic_report("Linux x86_64 KVM <Test & Dev>", "Linux", "x86_64", "kvm"),
            make_synthetic_report("macOS arm64 HVF", "Darwin", "arm64", "hvf"),
            make_synthetic_report("Linux arm64 KVM", "Linux", "aarch64", "kvm"),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = pathlib.Path(tmpdir)
            written = charts.render_all_charts(reports, out_dir, themes=["dark", "light"])
            self.assertEqual(len(written), 8)
            for svg_path in written:
                text = svg_path.read_text(encoding="utf-8")
                self.assertIsNone(self.NON_FINITE_RE.search(text), f"non-finite token in {svg_path}")
                root = ET.fromstring(text)
                self.assertTrue(root.tag.endswith("svg"))
                self.assertIn("viewBox", root.attrib)

    def test_strict_badge_distinguishes_rss_mismatch_from_non_smaps_fallback(self) -> None:
        mismatch = make_synthetic_report("Linux Mismatch", "Linux", "x86_64", "kvm")
        mismatch["workloads"]["isolation_comparison"]["linux_hardening"]["strict_vm1"]["smaps"]["guest_vma"][
            "rss_eq_pss"
        ] = False
        svg_bad = charts.render_strict_isolation_svg([mismatch], "dark")
        self.assertIsNotNone(svg_bad)
        assert svg_bad is not None
        self.assertIn("RSS!=PSS", svg_bad)
        self.assertNotIn("0 ram.bin", svg_bad)
        self.assertIn(charts.THEMES["dark"]["badge_warn_bg"], svg_bad)

        no_smaps = make_synthetic_report("Linux Minimal", "Linux", "aarch64", "kvm")
        no_smaps["workloads"]["isolation_comparison"]["linux_hardening"]["strict_vm1"]["smaps"]["guest_vma"] = None
        svg_min = charts.render_strict_isolation_svg([no_smaps], "dark")
        self.assertIsNotNone(svg_min)
        assert svg_min is not None
        self.assertIn("0 ram.bin", svg_min)
        self.assertIn(charts.THEMES["dark"]["badge_ok_bg"], svg_min)

    def test_coding_agent_and_cow3_handle_malformed_or_extreme_values(self) -> None:
        rep = make_synthetic_report("Edge Host", "Linux", "x86_64", "kvm")
        agent_run = rep["workloads"]["coding_agent_tree"]["runs"][0]
        agent_run["ms_per_branch"] = None
        agent_run["end_to_end_ms"] = 0.0
        svg_agent = charts.render_coding_agent_svg([rep], "dark")
        self.assertIsNotNone(svg_agent)
        assert svg_agent is not None
        self.assertIsNone(self.NON_FINITE_RE.search(svg_agent))
        root_agent = ET.fromstring(svg_agent)
        for rect in root_agent.iter():
            if rect.tag.endswith("rect") and "width" in rect.attrib:
                self.assertLessEqual(float(rect.attrib["width"]), 1180.0)

        agent_run["ms_per_branch"] = float("nan")
        svg_nan = charts.render_coding_agent_svg([rep], "light")
        self.assertIsNotNone(svg_nan)
        assert svg_nan is not None
        self.assertIsNone(self.NON_FINITE_RE.search(svg_nan))

        rep["workloads"]["cow3_deep_chain"]["depth_points"][0]["fork_daemon_ms"] = -25.0
        svg_cow3 = charts.render_cow3_depth_svg([rep], "dark")
        self.assertIsNotNone(svg_cow3)
        assert svg_cow3 is not None
        self.assertIsNone(self.NON_FINITE_RE.search(svg_cow3))
        ET.fromstring(svg_cow3)

    def test_render_partial_report_and_cli_entrypoint(self) -> None:
        partial = make_synthetic_report("Single Host KVM", "Linux", "x86_64", "kvm")
        del partial["workloads"]["cow3_deep_chain"]
        with tempfile.TemporaryDirectory() as tmpdir:
            rep_path = pathlib.Path(tmpdir) / "report.json"
            out_dir = pathlib.Path(tmpdir) / "charts"
            rep_path.write_text(json.dumps(partial), encoding="utf-8")
            rc = charts.main([str(rep_path), "--out-dir", str(out_dir), "--themes", "dark"])
            self.assertEqual(rc, 0)
            svgs = sorted(p.name for p in out_dir.glob("*.svg"))
            self.assertEqual(
                svgs,
                [
                    "burst_fanout_dark.svg",
                    "coding_agent_rollout_dark.svg",
                    "isolation_strict_vs_standard_dark.svg",
                ],
            )
            for name in svgs:
                ET.fromstring((out_dir / name).read_text(encoding="utf-8"))

    def test_chart_helpers_handle_non_finite_values(self) -> None:
        self.assertEqual(charts.safe_float(float("nan"), 1.0), 1.0)
        self.assertEqual(charts.safe_float(float("inf"), 2.0), 2.0)
        self.assertEqual(charts.nice_axis_max(0.0), 1.0)
        self.assertGreaterEqual(charts.nice_axis_max(176.4), 176.4)
        self.assertEqual(charts.xml_text('A & <B> "C"'), "A &amp; &lt;B&gt; &quot;C&quot;")


if __name__ == "__main__":
    unittest.main()
