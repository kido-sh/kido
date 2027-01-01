//! Throttled single-line JSON progress reporting for `kido-ipsw`.

use std::fmt::Write as _;
use std::io::{self, Write as IoWrite};
use std::time::{Duration, Instant};

const DEFAULT_THROTTLE_INTERVAL: Duration = Duration::from_millis(120);

/// Receives incremental progress updates from IPSW inspection and extraction routines.
pub trait ProgressSink {
    fn report(&mut self, stage: &str, done_bytes: u64, total_bytes: u64, pct: f64, detail: &str);
}

/// Emits a byte-based progress update if a sink is active.
pub fn emit_progress(
    sink: &mut Option<&mut dyn ProgressSink>,
    stage: &str,
    done_bytes: u64,
    total_bytes: u64,
    detail: &str,
) {
    if let Some(s) = sink.as_deref_mut() {
        let pct = compute_pct(stage, done_bytes, total_bytes);
        s.report(stage, done_bytes, total_bytes, pct, detail);
    }
}

/// Emits a milestone/item-based progress update without polluting byte counters.
pub fn emit_step_progress(
    sink: &mut Option<&mut dyn ProgressSink>,
    stage: &str,
    done_items: u64,
    total_items: u64,
    detail: &str,
) {
    if let Some(s) = sink.as_deref_mut() {
        let pct = compute_pct(stage, done_items, total_items);
        s.report(stage, 0, 0, pct, detail);
    }
}

/// Escapes a string for embedding inside a JSON string literal.
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Computes a clamped percentage (`0.0..=100.0`). A `"done"` stage with `total == 0` reports `100.0`.
pub fn compute_pct(stage: &str, done: u64, total: u64) -> f64 {
    if total == 0 {
        return if stage == "done" { 100.0 } else { 0.0 };
    }
    ((done as f64) * 100.0 / (total as f64)).clamp(0.0, 100.0)
}

/// Formats a compact single-line JSON progress object.
pub fn format_progress_json(
    stage: &str,
    done_bytes: u64,
    total_bytes: u64,
    pct: f64,
    detail: &str,
) -> String {
    format!(
        "{{\"stage\":\"{}\",\"done_bytes\":{},\"total_bytes\":{},\"pct\":{:.1},\"detail\":\"{}\"}}",
        json_escape(stage),
        done_bytes,
        total_bytes,
        pct.clamp(0.0, 100.0),
        json_escape(detail),
    )
}

/// Progress sink writing throttled JSON lines to an arbitrary writer (typically `stderr`).
pub struct JsonWriterProgress<W: IoWrite> {
    writer: W,
    min_interval: Duration,
    last_stage: String,
    last_emit: Option<Instant>,
    last_completed: bool,
}

impl<W: IoWrite> JsonWriterProgress<W> {
    pub fn new(writer: W) -> Self {
        Self::with_interval(writer, DEFAULT_THROTTLE_INTERVAL)
    }

    pub fn with_interval(writer: W, min_interval: Duration) -> Self {
        Self {
            writer,
            min_interval,
            last_stage: String::new(),
            last_emit: None,
            last_completed: false,
        }
    }

    fn should_emit(&self, stage: &str, pct: f64, now: Instant) -> bool {
        if stage != self.last_stage {
            return true;
        }
        let completed = pct >= 100.0;
        if completed && !self.last_completed {
            return true;
        }
        match self.last_emit {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.min_interval,
        }
    }
}

impl<W: IoWrite> ProgressSink for JsonWriterProgress<W> {
    fn report(&mut self, stage: &str, done_bytes: u64, total_bytes: u64, pct: f64, detail: &str) {
        let now = Instant::now();
        let clamped = pct.clamp(0.0, 100.0);
        if !self.should_emit(stage, clamped, now) {
            return;
        }
        let line = format_progress_json(stage, done_bytes, total_bytes, clamped, detail);
        let _ = writeln!(self.writer, "{line}");
        let _ = self.writer.flush();
        self.last_stage.clear();
        self.last_stage.push_str(stage);
        self.last_emit = Some(now);
        self.last_completed = clamped >= 100.0;
    }
}

/// Convenience constructor for emitting JSON progress lines to `stderr`.
pub fn stderr_json_progress() -> JsonWriterProgress<io::Stderr> {
    JsonWriterProgress::new(io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_progress_json_escapes_and_handles_zero_byte_done() {
        let line = format_progress_json("extract_os", 512, 1024, 50.0, "os \"dmg\"\nline");
        assert_eq!(
            line,
            r#"{"stage":"extract_os","done_bytes":512,"total_bytes":1024,"pct":50.0,"detail":"os \"dmg\"\nline"}"#
        );
        assert_eq!(compute_pct("done", 0, 0), 100.0);
        assert_eq!(compute_pct("open", 0, 0), 0.0);
        assert_eq!(compute_pct("extract_os", 2000, 1000), 100.0);
    }

    #[test]
    fn throttles_same_stage_and_flushes_on_transition_or_completion() {
        let mut buf: Vec<u8> = Vec::new();
        let mut sink = JsonWriterProgress::with_interval(&mut buf, Duration::from_secs(60));
        sink.report("extract_os", 0, 1000, 0.0, "start");
        sink.report("extract_os", 200, 1000, 20.0, "mid1");
        sink.report("extract_os", 500, 1000, 50.0, "mid2");
        sink.report("extract_os", 1000, 1000, 100.0, "complete");
        sink.report("done", 0, 0, 100.0, "finished");
        drop(sink);

        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "expected start, complete, and transition: {text}");
        assert!(lines[0].contains("\"done_bytes\":0"));
        assert!(lines[1].contains("\"done_bytes\":1000"));
        assert!(lines[2].contains("\"stage\":\"done\""));
        assert!(lines[2].contains("\"pct\":100.0"));
    }
}
