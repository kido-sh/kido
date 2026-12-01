#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Pure-Python zero-dependency SVG chart renderer for kido agent rollout benchmarks.

Reads one or more JSON reports emitted by run_agent_rollout_bench.py and generates
publication-grade dark-mode and light-mode SVG charts covering:
  - burst_fanout_{dark,light}.svg
  - cow3_depth_scaling_{dark,light}.svg
  - coding_agent_rollout_{dark,light}.svg
  - isolation_strict_vs_standard_{dark,light}.svg
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys
from typing import Any
from xml.sax.saxutils import escape

FONT_SANS = (
    'ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", '
    'Roboto, Helvetica, Arial, sans-serif'
)
FONT_MONO = (
    'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, '
    '"Liberation Mono", monospace'
)

THEMES: dict[str, dict[str, Any]] = {
    "dark": {
        "bg": "#0d1117",
        "card": "#161b22",
        "card_alt": "#1c2128",
        "border": "#30363d",
        "grid": "#262c36",
        "text": "#e6edf3",
        "muted": "#8b949e",
        "badge_ok_bg": "#123524",
        "badge_ok_fg": "#3fb950",
        "badge_warn_bg": "#332610",
        "badge_warn_fg": "#d29922",
        "badge_na_bg": "#21262d",
        "badge_na_fg": "#8b949e",
        "series": ["#38bdf8", "#34d399", "#fbbf24", "#a78bfa", "#f87171"],
        "stack_fork": "#38bdf8",
        "stack_exec": "#a78bfa",
        "bar_before": "#64748b",
        "bar_after": "#34d399",
        "bar_std": "#38bdf8",
        "bar_strict": "#fbbf24",
    },
    "light": {
        "bg": "#ffffff",
        "card": "#f8fafc",
        "card_alt": "#f1f5f9",
        "border": "#cbd5e1",
        "grid": "#e2e8f0",
        "text": "#0f172a",
        "muted": "#475569",
        "badge_ok_bg": "#dcfce7",
        "badge_ok_fg": "#15803d",
        "badge_warn_bg": "#fef3c7",
        "badge_warn_fg": "#b45309",
        "badge_na_bg": "#e2e8f0",
        "badge_na_fg": "#475569",
        "series": ["#0284c7", "#059669", "#d97706", "#7c3aed", "#dc2626"],
        "stack_fork": "#0284c7",
        "stack_exec": "#7c3aed",
        "bar_before": "#94a3b8",
        "bar_after": "#059669",
        "bar_std": "#0284c7",
        "bar_strict": "#d97706",
    },
}


def safe_float(val: Any, default: float = 0.0) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return f


def fmt_num(val: float, decimals: int = 1) -> str:
    f = safe_float(val)
    if decimals == 0:
        return f"{round(f):,}"
    if abs(f) >= 1000.0:
        return f"{f:,.{decimals}f}"
    return f"{f:.{decimals}f}"


def fmt_duration_compact(ms: float) -> str:
    v = safe_float(ms)
    if v >= 1000.0:
        return f"{v / 1000.0:.2f}s"
    if v >= 10.0:
        return f"{v:.0f}ms"
    return f"{v:.1f}ms"


def fmt_mib_or_gib(mib: float) -> str:
    m = safe_float(mib)
    if m >= 1024.0:
        return f"{m / 1024.0:.2f} GiB"
    return f"{m:.1f} MiB"


def nice_axis_max(max_val: float) -> float:
    v = safe_float(max_val)
    if v <= 0.0:
        return 1.0
    exp = math.floor(math.log10(v))
    base = 10.0 ** exp
    frac = v / base
    for mult in (1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0):
        if frac <= mult:
            return mult * base
    return 10.0 * base


def truncate_label(text: str, max_len: int = 24) -> str:
    s = str(text)
    if len(s) <= max_len:
        return s
    return s[: max(1, max_len - 3)] + "..."


def xml_text(text: str) -> str:
    return escape(str(text), {'"': "&quot;", "'": "&apos;"})


def report_label(report: dict[str, Any], idx: int) -> str:
    host = report.get("host") or {}
    label = str(host.get("label") or "").strip()
    if label:
        return label
    os_name = host.get("os", "Host")
    arch = host.get("arch", "")
    backend = str(host.get("backend", "")).upper()
    combined = " ".join(p for p in (os_name, arch, backend) if p).strip()
    return combined or f"Platform {idx + 1}"


def svg_header(width: int, height: int, theme: dict[str, Any], title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{xml_text(title)}">',
        f'  <title>{xml_text(title)}</title>',
        f'  <rect x="0" y="0" width="{width}" height="{height}" rx="12" fill="{theme["bg"]}" />',
        f'  <text x="32" y="38" fill="{theme["text"]}" font-family="{xml_text(FONT_SANS)}" '
        f'font-size="20" font-weight="700">{xml_text(title)}</text>',
        f'  <text x="32" y="60" fill="{theme["muted"]}" font-family="{xml_text(FONT_SANS)}" '
        f'font-size="12.5">{xml_text(subtitle)}</text>',
    ]


def svg_legend(
    items: list[tuple[str, str]],
    x_start: float,
    y: float,
    theme: dict[str, Any],
) -> list[str]:
    parts: list[str] = []
    cx = x_start
    for label, color in items:
        parts.append(f'  <rect x="{cx:.1f}" y="{y - 9:.1f}" width="11" height="11" rx="3" fill="{color}" />')
        parts.append(
            f'  <text x="{cx + 16:.1f}" y="{y:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="12" font-weight="500">{xml_text(label)}</text>'
        )
        cx += 28 + len(label) * 6.8
    return parts


def svg_panel_card(
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str,
    theme: dict[str, Any],
) -> list[str]:
    return [
        f'  <rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="10" '
        f'fill="{theme["card"]}" stroke="{theme["border"]}" stroke-width="1" />',
        f'  <text x="{x + 18:.1f}" y="{y + 26:.1f}" fill="{theme["text"]}" '
        f'font-family="{xml_text(FONT_SANS)}" font-size="14" font-weight="600">{xml_text(title)}</text>',
        f'  <text x="{x + 18:.1f}" y="{y + 44:.1f}" fill="{theme["muted"]}" '
        f'font-family="{xml_text(FONT_SANS)}" font-size="11.5">{xml_text(subtitle)}</text>',
    ]


# ---------------------------------------------------------------------------
# Chart 1: Concurrent MicroVM Burst Fanout & CoW Memory Compression
# ---------------------------------------------------------------------------

def render_burst_fanout_svg(reports: list[dict[str, Any]], theme_name: str) -> str | None:
    theme = THEMES[theme_name]
    series_data: list[tuple[str, str, dict[int, dict[str, Any]]]] = []
    all_counts: set[int] = set()

    for idx, rep in enumerate(reports):
        burst = (rep.get("workloads") or {}).get("burst_fanout")
        if not burst or not burst.get("runs"):
            continue
        by_count: dict[int, dict[str, Any]] = {}
        for run in burst["runs"]:
            cnt = int(run.get("count", 0))
            if cnt > 0:
                by_count[cnt] = run
                all_counts.add(cnt)
        if by_count:
            color = theme["series"][len(series_data) % len(theme["series"])]
            series_data.append((report_label(rep, idx), color, by_count))

    if not series_data or not all_counts:
        return None

    counts = sorted(all_counts)
    width = 1180
    height = max(520, 210 + len(series_data) * 96)
    parts = svg_header(
        width,
        height,
        theme,
        "Concurrent MicroVM Burst Fanout & CoW Memory Density",
        "Live warm-snapshot fork bursts with 100% unique /dev/urandom and real physical RAM accounting",
    )
    parts.extend(svg_legend([(lbl, col) for lbl, col, _ in series_data], 32, 84, theme))

    # Left Panel: Fork Wall-Clock Time (ms) grouped by burst count.
    lx, ly, lw, lh = 32, 100, 566, height - 128
    parts.extend(
        svg_panel_card(
            lx,
            ly,
            lw,
            lh,
            "Burst Fork Wall-Clock Time & Amortized ms/VM",
            "Lower is faster | bars show total wall time (ms/VM annotated above)",
            theme,
        )
    )
    px0, py0, pw, ph = lx + 62, ly + 68, lw - 82, lh - 120
    max_wall = max(
        safe_float(r.get("fork_wall_ms", 0.0))
        for _, _, by_c in series_data
        for r in by_c.values()
    )
    y_max = nice_axis_max(max_wall * 1.2)

    for tick_i in range(5):
        frac = tick_i / 4.0
        yv = y_max * frac
        yy = py0 + ph - frac * ph
        parts.append(
            f'  <line x1="{px0:.1f}" y1="{yy:.1f}" x2="{px0 + pw:.1f}" y2="{yy:.1f}" '
            f'stroke="{theme["grid"]}" stroke-width="1" />'
        )
        parts.append(
            f'  <text x="{px0 - 8:.1f}" y="{yy + 4:.1f}" text-anchor="end" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5">{fmt_num(yv, 0)}</text>'
        )

    n_groups = len(counts)
    n_series = len(series_data)
    group_w = pw / max(1, n_groups)
    bar_pad = 8.0
    usable_w = group_w * 0.84
    bar_w = max(16.0, min(38.0, (usable_w - bar_pad * (n_series - 1)) / max(1, n_series)))

    for g_idx, cnt in enumerate(counts):
        gx_center = px0 + (g_idx + 0.5) * group_w
        present = [(s_idx, series_data[s_idx][1], series_data[s_idx][2][cnt]) for s_idx in range(n_series) if cnt in series_data[s_idx][2]]
        total_bw = len(present) * bar_w + max(0, len(present) - 1) * bar_pad
        start_x = gx_center - total_bw / 2.0
        for b_i, (_s_idx, color, run) in enumerate(present):
            wall_ms = max(0.0, safe_float(run.get("fork_wall_ms", 0.0)))
            ms_vm = max(0.0, safe_float(run.get("ms_per_vm", 0.0)))
            bh = min(ph, max(3.0, (wall_ms / y_max) * ph))
            bx = start_x + b_i * (bar_w + bar_pad)
            by = py0 + ph - bh
            parts.append(
                f'  <rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
                f'rx="4" fill="{color}" />'
            )
            val_lbl = fmt_duration_compact(wall_ms)
            parts.append(
                f'  <text x="{bx + bar_w / 2:.1f}" y="{by - 15:.1f}" text-anchor="middle" '
                f'fill="{theme["text"]}" font-family="{xml_text(FONT_MONO)}" font-size="9" font-weight="600">'
                f'{val_lbl}</text>'
            )
            parts.append(
                f'  <text x="{bx + bar_w / 2:.1f}" y="{by - 5:.1f}" text-anchor="middle" '
                f'fill="{theme["muted"]}" font-family="{xml_text(FONT_MONO)}" font-size="8.2">'
                f'{ms_vm:.1f}</text>'
            )
        parts.append(
            f'  <text x="{gx_center:.1f}" y="{py0 + ph + 18:.1f}" text-anchor="middle" '
            f'fill="{theme["text"]}" font-family="{xml_text(FONT_MONO)}" font-size="11.5" font-weight="600">'
            f'{cnt} VMs</text>'
        )

    # Right Panel: Peak Burst CoW Memory Compression per Platform (horizontal bars + callouts).
    rx, ry, rw, rh = 614, 100, 534, height - 128
    parts.extend(
        svg_panel_card(
            rx,
            ry,
            rw,
            rh,
            "CoW Physical Memory Density (Logical RAM / Physical RAM)",
            "Higher multiplier is denser | peak verified burst per platform",
            theme,
        )
    )

    peak_rows: list[tuple[str, str, dict[str, Any]]] = []
    for label, color, by_c in series_data:
        max_c = max(by_c.keys())
        peak_rows.append((label, color, by_c[max_c]))

    max_ratio = max(safe_float(r.get("cow_ratio_pre_exec", 1.0)) for _, _, r in peak_rows)
    ratio_axis = nice_axis_max(max_ratio * 1.15)
    row_y = ry + 76
    row_h = min(92.0, (rh - 96.0) / max(1, len(peak_rows)))
    bar_x = rx + 22
    bar_max_w = rw - 44

    for label, color, run in peak_rows:
        cnt = int(run.get("count", 0))
        logical_gib = safe_float(run.get("logical_ram_gib", 0.0))
        phys_mib = safe_float((run.get("memory_pre_exec") or {}).get("physical_mib", 0.0))
        ratio = max(0.0, safe_float(run.get("cow_ratio_pre_exec", 0.0)))
        vms_sec = max(0.0, safe_float(run.get("vms_per_sec", 0.0)))
        rng_ok = int(run.get("unique_urandom", 0))

        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="12.5" font-weight="600">'
            f'{xml_text(truncate_label(label, 28))} ({cnt} live VMs)</text>'
        )
        parts.append(
            f'  <text x="{bar_x + bar_max_w:.1f}" y="{row_y:.1f}" text-anchor="end" '
            f'fill="{color}" font-family="{xml_text(FONT_MONO)}" font-size="13" font-weight="700">'
            f'{ratio:.1f}x CoW</text>'
        )
        # Progress bar background
        bar_bg_y = row_y + 10
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{bar_bg_y:.1f}" width="{bar_max_w:.1f}" height="18" '
            f'rx="5" fill="{theme["card_alt"]}" stroke="{theme["border"]}" stroke-width="1" />'
        )
        fill_w = min(bar_max_w, max(8.0, (ratio / ratio_axis) * bar_max_w))
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{bar_bg_y:.1f}" width="{fill_w:.1f}" height="18" '
            f'rx="5" fill="{color}" />'
        )
        detail = (
            f"{logical_gib:.1f} GiB logical -> {fmt_mib_or_gib(phys_mib)} physical | "
            f"{vms_sec:.1f} VMs/s | urandom {rng_ok}/{cnt}"
        )
        parts.append(
            f'  <text x="{bar_x:.1f}" y="{bar_bg_y + 34:.1f}" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5">{xml_text(detail)}</text>'
        )
        row_y += row_h

    parts.append("</svg>\n")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Chart 2: Deep KIDOCOW3 Rollout Chain Flat Scaling & GC/Compact Reclamation
# ---------------------------------------------------------------------------

def render_cow3_depth_svg(reports: list[dict[str, Any]], theme_name: str) -> str | None:
    theme = THEMES[theme_name]
    series_data: list[tuple[str, str, dict[str, Any]]] = []
    for idx, rep in enumerate(reports):
        cow3 = (rep.get("workloads") or {}).get("cow3_deep_chain")
        if cow3 and cow3.get("depth_points"):
            color = theme["series"][len(series_data) % len(theme["series"])]
            series_data.append((report_label(rep, idx), color, cow3))

    if not series_data:
        return None

    width = 1180
    height = max(500, 210 + len(series_data) * 94)
    parts = svg_header(
        width,
        height,
        theme,
        "KIDOCOW3 Deep Rollout Chain: Flat O(1) Fork Scaling & Disk Reclamation",
        "Nested persistent snapshot/fork chains, O(1) intermediate snapshot removal, live GC & compaction",
    )
    parts.extend(svg_legend([(lbl, col) for lbl, col, _ in series_data], 32, 84, theme))

    # Left Panel: Fork latency (daemon ms) vs chain depth.
    lx, ly, lw, lh = 32, 100, 620, height - 128
    parts.extend(
        svg_panel_card(
            lx,
            ly,
            lw,
            lh,
            "Persistent Fork Latency vs Snapshot Depth (daemon ms)",
            "Flat trajectory proves O(1) radix lookup across deep rollout chains",
            theme,
        )
    )
    px0, py0, pw, ph = lx + 58, ly + 66, lw - 84, lh - 110
    max_depth = max(int(d["depth"]) for _, _, c in series_data for d in c["depth_points"])
    max_ms = max(safe_float(d.get("fork_daemon_ms", 0.0)) for _, _, c in series_data for d in c["depth_points"])
    y_max = nice_axis_max(max_ms * 1.25)

    for tick_i in range(5):
        frac = tick_i / 4.0
        yy = py0 + ph - frac * ph
        parts.append(
            f'  <line x1="{px0:.1f}" y1="{yy:.1f}" x2="{px0 + pw:.1f}" y2="{yy:.1f}" '
            f'stroke="{theme["grid"]}" stroke-width="1" />'
        )
        parts.append(
            f'  <text x="{px0 - 8:.1f}" y="{yy + 4:.1f}" text-anchor="end" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5">{fmt_num(y_max * frac, 1)}</text>'
        )

    x_ticks = sorted({1, max(1, max_depth // 4), max(1, max_depth // 2), max(1, (3 * max_depth) // 4), max_depth})
    for xt in x_ticks:
        frac_x = 0.0 if max_depth <= 1 else (xt - 1) / (max_depth - 1)
        xx = px0 + frac_x * pw
        parts.append(
            f'  <line x1="{xx:.1f}" y1="{py0:.1f}" x2="{xx:.1f}" y2="{py0 + ph:.1f}" '
            f'stroke="{theme["grid"]}" stroke-width="1" stroke-dasharray="3 3" />'
        )
        parts.append(
            f'  <text x="{xx:.1f}" y="{py0 + ph + 18:.1f}" text-anchor="middle" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5">d{xt}</text>'
        )

    pill_overlays: list[str] = []
    for _label, color, cow3 in series_data:
        pts = cow3["depth_points"]
        coords: list[tuple[float, float, int, float]] = []
        for pt in pts:
            d = int(pt["depth"])
            ms = max(0.0, safe_float(pt.get("fork_daemon_ms", 0.0)))
            fx = 0.0 if max_depth <= 1 else (d - 1) / (max_depth - 1)
            xx = px0 + fx * pw
            yy = max(py0, min(py0 + ph, py0 + ph - (ms / y_max) * ph))
            coords.append((xx, yy, d, ms))
        poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _, _ in coords)
        parts.append(
            f'  <polyline fill="none" stroke="{color}" stroke-width="2.2" '
            f'stroke-linejoin="round" stroke-linecap="round" points="{poly}" />'
        )
        # Highlight start, mid, and end points; defer pill tags so they render above all lines.
        key_indices = sorted({0, len(coords) // 2, len(coords) - 1})
        for ki in key_indices:
            cx, cy, depth_v, ms_v = coords[ki]
            parts.append(f'  <circle cx="{cx:.1f}" cy="{cy:.1f}" r="4" fill="{color}" />')
            if ki == len(coords) - 1:
                tag = f"d{depth_v}: {ms_v:.1f}ms"
                pill_w = len(tag) * 6.4 + 12.0
                pill_x = min(px0 + pw - pill_w, max(px0, cx - pill_w - 6.0))
                pill_y = max(py0 + 2.0, cy - 23.0)
                pill_overlays.append(
                    f'  <rect x="{pill_x:.1f}" y="{pill_y:.1f}" width="{pill_w:.1f}" height="18" '
                    f'rx="4" fill="{theme["card"]}" stroke="{color}" stroke-width="1" />'
                )
                pill_overlays.append(
                    f'  <text x="{pill_x + pill_w / 2:.1f}" y="{pill_y + 12.5:.1f}" text-anchor="middle" '
                    f'fill="{color}" font-family="{xml_text(FONT_MONO)}" font-size="9.5" font-weight="600">'
                    f'{tag}</text>'
                )
    parts.extend(pill_overlays)

    # Right Panel: Arena Size Before vs After GC+Compact and O(1) Delete Latency.
    rx, ry, rw, rh = 672, 100, 476, height - 128
    parts.extend(
        svg_panel_card(
            rx,
            ry,
            rw,
            rh,
            "Arena Space Reclamation & O(1) Intermediate Deletes",
            "Live disk gc + compact after deleting intermediate snapshots",
            theme,
        )
    )

    max_mib = max(
        safe_float((c.get("inspect_before") or {}).get("segment_bytes", 0)) / 1048576.0
        for _, _, c in series_data
    )
    mib_axis = nice_axis_max(max(1.0, max_mib * 1.1))
    row_y = ry + 74
    row_h = min(94.0, (rh - 90.0) / max(1, len(series_data)))
    bar_x = rx + 20
    bar_w_max = rw - 40

    for label, color, cow3 in series_data:
        bef_mib = safe_float((cow3.get("inspect_before") or {}).get("segment_bytes", 0)) / 1048576.0
        aft_mib = safe_float((cow3.get("inspect_after") or {}).get("segment_bytes", 0)) / 1048576.0
        rec_pct = safe_float(cow3.get("total_reclaimed_pct", 0.0))
        del_p50 = safe_float(((cow3.get("intermediate_deletes") or {}).get("latency_ms") or {}).get("p50", 0.0))
        drift = safe_float(cow3.get("depth_drift_pct", 0.0))
        depth_n = int(cow3.get("depth", 0))

        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="11.5" font-weight="600">'
            f'{xml_text(truncate_label(label, 30))} (d1..d{depth_n})</text>'
        )
        parts.append(
            f'  <text x="{bar_x + bar_w_max:.1f}" y="{row_y:.1f}" text-anchor="end" '
            f'fill="{theme["bar_after"]}" font-family="{xml_text(FONT_MONO)}" font-size="12" font-weight="700">'
            f'-{rec_pct:.1f}% disk</text>'
        )
        w_bef = min(bar_w_max, max(6.0, (max(0.0, bef_mib) / mib_axis) * bar_w_max))
        w_aft = min(bar_w_max, max(6.0, (max(0.0, aft_mib) / mib_axis) * bar_w_max))
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{row_y + 8:.1f}" width="{w_bef:.1f}" height="12" '
            f'rx="3" fill="{theme["bar_before"]}" />'
        )
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{row_y + 23:.1f}" width="{w_aft:.1f}" height="12" '
            f'rx="3" fill="{color}" />'
        )
        summary = (
            f"Before {bef_mib:.2f} MiB -> After {aft_mib:.2f} MiB | "
            f"del p50 {del_p50:.1f}ms | depth delta {drift:+.1f}%"
        )
        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y + 52:.1f}" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10">{xml_text(summary)}</text>'
        )
        row_y += row_h

    parts.append("</svg>\n")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Chart 3: Coding-Agent Multi-Branch Rollout Tree
# ---------------------------------------------------------------------------

def render_coding_agent_svg(reports: list[dict[str, Any]], theme_name: str) -> str | None:
    theme = THEMES[theme_name]
    rows: list[tuple[str, str, dict[str, Any]]] = []
    for idx, rep in enumerate(reports):
        agent = (rep.get("workloads") or {}).get("coding_agent_tree")
        if agent and agent.get("runs"):
            best = max(agent["runs"], key=lambda r: int(r.get("branches", 0)))
            color = theme["series"][len(rows) % len(theme["series"])]
            rows.append((report_label(rep, idx), color, best))

    if not rows:
        return None

    width = 1180
    height = max(470, 210 + len(rows) * 86)
    parts = svg_header(
        width,
        height,
        theme,
        "Parallel Coding-Agent Multi-Branch Rollout Tree",
        "Fork N isolated microVMs + divergent git patches + SQLite writes + unit tests + verdict collection",
    )
    parts.extend(
        svg_legend(
            [
                ("Fork N MicroVMs", theme["stack_fork"]),
                ("Divergent Edit + SQLite + Git + Unit Tests", theme["stack_exec"]),
            ],
            32,
            84,
            theme,
        )
    )

    # Left Panel: End-to-End Stacked Latency Bars.
    lx, ly, lw, lh = 32, 100, 560, height - 128
    parts.extend(
        svg_panel_card(
            lx,
            ly,
            lw,
            lh,
            "End-to-End Multi-Branch Rollout Time (ms)",
            "Total wall time from warm snapshot to collected unit test verdicts",
            theme,
        )
    )
    max_e2e = max(
        max(
            1.0,
            safe_float(r.get("end_to_end_ms", 0.0)),
            max(0.0, safe_float(r.get("fork_wall_ms", 0.0))) + max(0.0, safe_float(r.get("exec_wall_ms", 0.0))),
        )
        for _, _, r in rows
    )
    e2e_axis = nice_axis_max(max_e2e * 1.2)
    bar_x = lx + 20
    bar_w_max = lw - 40
    row_y = ly + 78
    row_h = min(84.0, (lh - 96.0) / max(1, len(rows)))

    for label, _color, run in rows:
        branches = int(run.get("branches", 0))
        fork_ms = max(0.0, safe_float(run.get("fork_wall_ms", 0.0)))
        exec_ms = max(0.0, safe_float(run.get("exec_wall_ms", 0.0)))
        e2e_ms = max(0.0, safe_float(run.get("end_to_end_ms", fork_ms + exec_ms)))
        bps = max(0.0, safe_float(run.get("branches_per_sec", 0.0)))
        ms_per_branch = max(0.0, safe_float(run.get("ms_per_branch", 0.0)))

        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="12.5" font-weight="600">'
            f'{xml_text(truncate_label(label, 28))} ({branches} branches)</text>'
        )
        parts.append(
            f'  <text x="{bar_x + bar_w_max:.1f}" y="{row_y:.1f}" text-anchor="end" '
            f'fill="{theme["text"]}" font-family="{xml_text(FONT_MONO)}" font-size="12" font-weight="700">'
            f'{e2e_ms:.0f} ms ({bps:.1f}/s)</text>'
        )
        w_fork = min(bar_w_max - 4.0, max(4.0, (fork_ms / e2e_axis) * bar_w_max))
        w_exec = min(max(0.0, bar_w_max - w_fork), max(4.0, (exec_ms / e2e_axis) * bar_w_max))
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{row_y + 10:.1f}" width="{w_fork:.1f}" height="20" '
            f'rx="4" fill="{theme["stack_fork"]}" />'
        )
        parts.append(
            f'  <rect x="{bar_x + w_fork:.1f}" y="{row_y + 10:.1f}" width="{w_exec:.1f}" height="20" '
            f'rx="4" fill="{theme["stack_exec"]}" />'
        )
        sub = f"fork {fork_ms:.1f} ms | edit+sqlite+git+test {exec_ms:.1f} ms | {ms_per_branch:.1f} ms/branch"
        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y + 46:.1f}" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.2">{xml_text(sub)}</text>'
        )
        row_y += row_h

    # Right Panel: Isolation & Verification Summary Cards.
    rx, ry, rw, rh = 612, 100, 536, height - 128
    parts.extend(
        svg_panel_card(
            rx,
            ry,
            rw,
            rh,
            "Cross-Branch Isolation & Memory Efficiency Verification",
            "Every branch commits divergent code, mutates SQLite, and runs tests live",
            theme,
        )
    )
    card_y = ry + 64
    card_h = min(82.0, (rh - 80.0) / max(1, len(rows)))
    for label, color, run in rows:
        branches = int(run.get("branches", 0))
        commits = int(run.get("distinct_commits", 0))
        verdicts = int(run.get("verdict_matches", 0))
        leaks = int(run.get("sibling_leak_count", 0))
        cow_r = safe_float(run.get("cow_ratio", 0.0))
        phys_mib = safe_float((run.get("memory") or {}).get("physical_mib", 0.0))
        tc = str(run.get("toolchain", "posix-sh"))
        ok = bool(run.get("isolation_verified", False))

        parts.append(
            f'  <rect x="{rx + 18:.1f}" y="{card_y:.1f}" width="{rw - 36:.1f}" height="{card_h - 10:.1f}" '
            f'rx="8" fill="{theme["card_alt"]}" stroke="{theme["border"]}" stroke-width="1" />'
        )
        parts.append(
            f'  <rect x="{rx + 18:.1f}" y="{card_y:.1f}" width="4" height="{card_h - 10:.1f}" '
            f'rx="2" fill="{color}" />'
        )
        parts.append(
            f'  <text x="{rx + 32:.1f}" y="{card_y + 22:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="12" font-weight="600">'
            f'{xml_text(truncate_label(label, 30))}</text>'
        )
        badge_bg = theme["badge_ok_bg"] if ok else theme["badge_warn_bg"]
        badge_fg = theme["badge_ok_fg"] if ok else theme["badge_warn_fg"]
        badge_txt = "100% ISOLATED" if ok else "CHECK FAILED"
        parts.append(
            f'  <rect x="{rx + rw - 134:.1f}" y="{card_y + 8:.1f}" width="106" height="20" rx="10" fill="{badge_bg}" />'
        )
        parts.append(
            f'  <text x="{rx + rw - 81:.1f}" y="{card_y + 22:.1f}" text-anchor="middle" fill="{badge_fg}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10" font-weight="700">{badge_txt}</text>'
        )
        line2 = (
            f"{tc} | commits {commits}/{branches} | verdicts {verdicts}/{branches} | leaks {leaks}"
        )
        line3 = f"live RAM {fmt_mib_or_gib(phys_mib)} ({cow_r:.1f}x CoW)"
        parts.append(
            f'  <text x="{rx + 32:.1f}" y="{card_y + 41:.1f}" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="9.8">{xml_text(line2)}</text>'
        )
        parts.append(
            f'  <text x="{rx + 32:.1f}" y="{card_y + 57:.1f}" fill="{color}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10" font-weight="600">{xml_text(line3)}</text>'
        )
        card_y += card_h

    parts.append("</svg>\n")
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Chart 4: Standard CoW vs Hardware-Verified Zero-Trust --isolation=strict
# ---------------------------------------------------------------------------

def render_strict_isolation_svg(reports: list[dict[str, Any]], theme_name: str) -> str | None:
    theme = THEMES[theme_name]
    rows: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for idx, rep in enumerate(reports):
        iso = (rep.get("workloads") or {}).get("isolation_comparison")
        if iso and iso.get("standard_fork") and iso.get("strict_fork"):
            rows.append((report_label(rep, idx), rep.get("host") or {}, iso))

    if not rows:
        return None

    width = 1180
    height = max(480, 210 + len(rows) * 88)
    parts = svg_header(
        width,
        height,
        theme,
        "Standard CoW vs Hardware-Verified Zero-Trust --isolation=strict",
        "Warm fork latency trade-off and live kernel/hypervisor zero-trust isolation proofs",
    )
    parts.extend(
        svg_legend(
            [
                ("Standard CoW (--isolation=standard)", theme["bar_std"]),
                ("Zero-Trust (--isolation=strict)", theme["bar_strict"]),
            ],
            32,
            84,
            theme,
        )
    )

    # Left Panel: Log-scaled latency comparison bars so ~5ms and ~900ms both stay readable.
    lx, ly, lw, lh = 32, 100, 506, height - 128
    parts.extend(
        svg_panel_card(
            lx,
            ly,
            lw,
            lh,
            "Warm Fork Latency: Standard vs Strict (p50 ms, log10 scale)",
            "Strict re-hashes base image & allocates private anonymous RAM per tenant",
            theme,
        )
    )
    max_ms = max(
        max(
            safe_float((iso["standard_fork"].get("daemon_ms") or {}).get("p50", 1.0)),
            safe_float((iso["strict_fork"].get("daemon_ms") or {}).get("p50", 1.0)),
        )
        for _, _, iso in rows
    )
    log_max = max(3.2, math.ceil(math.log10(max(10.0, max_ms)) * 2.0) / 2.0)
    bar_x = lx + 20
    bar_w_max = lw - 110

    def _log_w(ms: float) -> float:
        val = max(1.0, safe_float(ms, 1.0))
        return min(bar_w_max, max(8.0, (math.log10(val) / log_max) * bar_w_max))

    row_y = ly + 78
    row_h = min(88.0, (lh - 102.0) / max(1, len(rows)))
    for label, _host, iso in rows:
        std_ms = safe_float((iso["standard_fork"].get("daemon_ms") or {}).get("p50", 0.0))
        strict_ms = safe_float((iso["strict_fork"].get("daemon_ms") or {}).get("p50", 0.0))
        parts.append(
            f'  <text x="{bar_x:.1f}" y="{row_y:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="12.5" font-weight="600">'
            f'{xml_text(truncate_label(label, 34))}</text>'
        )
        ws = _log_w(std_ms)
        wt = _log_w(strict_ms)
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{row_y + 8:.1f}" width="{ws:.1f}" height="16" '
            f'rx="4" fill="{theme["bar_std"]}" />'
        )
        parts.append(
            f'  <text x="{bar_x + ws + 8:.1f}" y="{row_y + 20:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5" font-weight="600">{std_ms:.2f} ms</text>'
        )
        parts.append(
            f'  <rect x="{bar_x:.1f}" y="{row_y + 29:.1f}" width="{wt:.1f}" height="16" '
            f'rx="4" fill="{theme["bar_strict"]}" />'
        )
        parts.append(
            f'  <text x="{bar_x + wt + 8:.1f}" y="{row_y + 41:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="10.5" font-weight="600">{strict_ms:.2f} ms</text>'
        )
        row_y += row_h

    # Right Panel: Live Verification Matrix.
    rx, ry, rw, rh = 556, 100, 592, height - 128
    parts.extend(
        svg_panel_card(
            rx,
            ry,
            rw,
            rh,
            "Live Hardware & Kernel Isolation Verification Matrix",
            "Probed directly on concurrent live strict microVMs during benchmark execution",
            theme,
        )
    )
    cols = ["Anon RAM", "SMT Cookie", "AES-XTS Disk", "SSRF Refusal"]
    col_x0 = rx + 218
    col_step = (rw - 234) / len(cols)
    hdr_y = ry + 72
    for ci, cname in enumerate(cols):
        cx = col_x0 + (ci + 0.5) * col_step
        parts.append(
            f'  <text x="{cx:.1f}" y="{hdr_y:.1f}" text-anchor="middle" fill="{theme["muted"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="11" font-weight="600">{cname}</text>'
        )

    mat_y = ry + 96
    mat_h = min(74.0, (rh - 110.0) / max(1, len(rows)))

    def _pill(cx: float, cy: float, status: str, text: str) -> list[str]:
        if status == "ok":
            bg, fg = theme["badge_ok_bg"], theme["badge_ok_fg"]
        elif status == "na":
            bg, fg = theme["badge_na_bg"], theme["badge_na_fg"]
        else:
            bg, fg = theme["badge_warn_bg"], theme["badge_warn_fg"]
        pw_box = col_step - 10
        return [
            f'  <rect x="{cx - pw_box / 2:.1f}" y="{cy - 12:.1f}" width="{pw_box:.1f}" height="24" rx="6" fill="{bg}" />',
            f'  <text x="{cx:.1f}" y="{cy + 4:.1f}" text-anchor="middle" fill="{fg}" '
            f'font-family="{xml_text(FONT_MONO)}" font-size="9.5" font-weight="700">{xml_text(text)}</text>',
        ]

    for label, host, iso in rows:
        is_linux = str(host.get("os", "")).lower() == "linux"
        lh_info = iso.get("linux_hardening") or {}
        s1 = lh_info.get("strict_vm1") or {}
        smaps = s1.get("smaps") or {}
        gvma = smaps.get("guest_vma") or {}
        mem_cmp = iso.get("two_vm_memory") or {}
        std_m = safe_float((mem_cmp.get("standard") or {}).get("physical_mib", 0.0))
        str_m = safe_float((mem_cmp.get("strict") or {}).get("physical_mib", 0.0))

        # Column 1: Anonymous RAM / Zero Shared Pages
        if is_linux and s1.get("privileged_probe") and smaps:
            if smaps.get("ram_bin_vmas", 1) == 0 and gvma:
                if gvma.get("rss_eq_pss"):
                    c1 = ("ok", "RSS==PSS")
                else:
                    c1 = ("warn", "RSS!=PSS")
            elif smaps.get("ram_bin_vmas", 1) == 0:
                c1 = ("ok", "0 ram.bin")
            else:
                c1 = ("warn", "CHECK")
        elif is_linux and s1.get("non_root_maps_eacces"):
            c1 = ("ok", "DUMP=0")
        elif not is_linux and str_m > std_m:
            c1 = ("ok", "0 SHARED")
        else:
            c1 = ("na", "N/A")

        # Column 2: PR_SCHED_CORE SMT Cookie
        if not is_linux:
            c2 = ("na", "macOS N/A")
        elif lh_info.get("sched_core_distinct"):
            c2 = ("ok", "DISTINCT")
        elif s1.get("non_root_maps_eacces") and not s1.get("privileged_probe"):
            c2 = ("na", "NO ROOT")
        else:
            ck_reason = str((s1.get("sched_core") or {}).get("reason", "NO SMT"))
            c2 = ("na", truncate_label(ck_reason, 9))

        # Column 3: AES-256-XTS Encrypted Arena
        aes = iso.get("strict_encrypted_arena") or {}
        c3 = ("ok", "0 LEAKS") if aes.get("verified") else ("warn", "FAIL")

        # Column 4: SSRF Refusal
        ssrf = iso.get("ssrf_egress") or {}
        probes = ssrf.get("probes") or []
        ref_n = sum(1 for p in probes if p.get("refused"))
        c4 = ("ok", f"{ref_n}/{len(probes)} RST") if ssrf.get("all_refused") and probes else ("warn", f"{ref_n}/{len(probes)}")

        parts.append(
            f'  <line x1="{rx + 18:.1f}" y1="{mat_y - 20:.1f}" x2="{rx + rw - 18:.1f}" y2="{mat_y - 20:.1f}" '
            f'stroke="{theme["grid"]}" stroke-width="1" />'
        )
        parts.append(
            f'  <text x="{rx + 20:.1f}" y="{mat_y + 4:.1f}" fill="{theme["text"]}" '
            f'font-family="{xml_text(FONT_SANS)}" font-size="11" font-weight="600">'
            f'{xml_text(truncate_label(label, 30))}</text>'
        )
        for ci, (st, txt) in enumerate((c1, c2, c3, c4)):
            cx = col_x0 + (ci + 0.5) * col_step
            parts.extend(_pill(cx, mat_y, st, txt))
        mat_y += mat_h

    parts.append("</svg>\n")
    return "\n".join(parts)


CHART_RENDERERS = [
    ("burst_fanout", render_burst_fanout_svg),
    ("cow3_depth_scaling", render_cow3_depth_svg),
    ("coding_agent_rollout", render_coding_agent_svg),
    ("isolation_strict_vs_standard", render_strict_isolation_svg),
]


def render_all_charts(
    reports: list[dict[str, Any]],
    out_dir: pathlib.Path,
    themes: list[str] | None = None,
) -> list[pathlib.Path]:
    """Render all applicable charts for the provided reports into out_dir."""
    chosen_themes = themes or ["dark", "light"]
    for t in chosen_themes:
        if t not in THEMES:
            raise ValueError(f"unsupported theme: {t!r} (valid: {', '.join(THEMES)})")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[pathlib.Path] = []
    for base_name, renderer in CHART_RENDERERS:
        for theme_name in chosen_themes:
            svg_text = renderer(reports, theme_name)
            if svg_text is None:
                continue
            out_path = out_dir / f"{base_name}_{theme_name}.svg"
            out_path.write_text(svg_text, encoding="utf-8")
            written.append(out_path)
    return written


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render dark-mode and light-mode SVG charts from kido agent rollout JSON reports.",
    )
    parser.add_argument("reports", nargs="+", help="One or more JSON benchmark report files")
    parser.add_argument("--out-dir", required=True, help="Output directory for generated SVG files")
    parser.add_argument(
        "--themes",
        default="dark,light",
        help="Comma-separated themes to render from {dark,light} (default: dark,light)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    loaded: list[dict[str, Any]] = []
    for raw_path in args.reports:
        p = pathlib.Path(raw_path)
        loaded.append(json.loads(p.read_text(encoding="utf-8")))
    themes = [t.strip().lower() for t in args.themes.split(",") if t.strip()]
    written = render_all_charts(loaded, pathlib.Path(args.out_dir), themes=themes)
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
