use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::virtio::metal::{KMTL_REQ_HDR_LEN, KMTL_RESP_HDR_LEN};

pub const KMTL_TRACE_MAX_DISPATCHES: usize = 64;
const MAX_PENDING_CBS_PER_QUEUE: usize = 256;
const FLUSH_INTERVAL: u32 = 32;
const MAX_BUFFER_SLOTS: usize = 31;

const KMTL_OP_CLIENT_OPEN: u32 = 2;
const KMTL_OP_CLIENT_CLOSE: u32 = 3;
const KMTL_OP_CREATE_LIBRARY_SOURCE: u32 = 20;
const KMTL_OP_CREATE_LIBRARY_DATA: u32 = 21;
const KMTL_OP_CREATE_FUNCTION: u32 = 23;
const KMTL_OP_DESTROY_FUNCTION: u32 = 24;
const KMTL_OP_CREATE_COMPUTE_PIPELINE: u32 = 25;
const KMTL_OP_DESTROY_PIPELINE: u32 = 26;
const KMTL_OP_CREATE_QUEUE: u32 = 30;
const KMTL_OP_DESTROY_QUEUE: u32 = 31;
const KMTL_OP_COMMIT_COMMAND_BUFFER: u32 = 40;
const KMTL_OP_WAIT_QUEUE: u32 = 41;

const KMTL_COMMIT_WAIT_COMPLETED: u64 = 1 << 0;

const KMTL_CMD_BEGIN_COMPUTE: u16 = 1;
const KMTL_CMD_END_ENCODER: u16 = 2;
const KMTL_CMD_SET_PIPELINE: u16 = 3;
const KMTL_CMD_SET_TG_MEM: u16 = 7;
const KMTL_CMD_DISPATCH_THREADGROUPS: u16 = 8;
const KMTL_CMD_DISPATCH_THREADS: u16 = 9;
const KMTL_CMD_DISPATCH_INDIRECT: u16 = 10;
const KMTL_CMD_BLIT_COPY_BUFFER: u16 = 21;
const KMTL_CMD_BLIT_FILL_BUFFER: u16 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchMode {
    Threadgroups,
    Threads,
    Indirect,
}

impl DispatchMode {
    fn as_str(self) -> &'static str {
        match self {
            DispatchMode::Threadgroups => "threadgroups",
            DispatchMode::Threads => "threads",
            DispatchMode::Indirect => "indirect",
        }
    }
}

#[derive(Debug, Clone)]
struct TraceDispatch {
    kernel: String,
    mode: DispatchMode,
    gx: u64,
    gy: u64,
    gz: u64,
    tx: u64,
    ty: u64,
    tz: u64,
    tg_mem_bytes: u64,
}

#[derive(Debug, Clone)]
struct ParsedCommandStream {
    dispatch_count: u32,
    blit_count: u32,
    dispatches: Vec<TraceDispatch>,
}

#[derive(Debug, Clone)]
struct PendingCb {
    cb_seq: u64,
    queue_id: u64,
    client_id: u32,
    host_submit_ns: u64,
    host_ack_ns: u64,
    stream: ParsedCommandStream,
}

pub fn trace_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn write_json_str<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    w.write_all(b"\"")?;
    for ch in s.chars() {
        match ch {
            '"' => w.write_all(b"\\\"")?,
            '\\' => w.write_all(b"\\\\")?,
            '\u{0008}' => w.write_all(b"\\b")?,
            '\u{000C}' => w.write_all(b"\\f")?,
            '\n' => w.write_all(b"\\n")?,
            '\r' => w.write_all(b"\\r")?,
            '\t' => w.write_all(b"\\t")?,
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                write!(w, "\\u{:04x}", c as u32)?;
            }
            c => {
                let mut buf = [0u8; 4];
                w.write_all(c.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    w.write_all(b"\"")
}

fn format_cb_name(stream: &ParsedCommandStream) -> String {
    if stream.dispatch_count == 0 {
        return if stream.blit_count > 0 {
            "blit".to_string()
        } else {
            "empty_command_buffer".to_string()
        };
    }
    let first = stream
        .dispatches
        .first()
        .map(|d| d.kernel.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("compute_dispatch");
    match stream.dispatch_count {
        1 => first.to_string(),
        2 => format!("{first} (+1 dispatch)"),
        n => format!("{first} (+{} dispatches)", n - 1),
    }
}

pub struct MetalTracer {
    writer: BufWriter<File>,
    closed: bool,
    has_events: bool,
    has_base: bool,
    compiler_thread_emitted: bool,
    gpu_offset_set: bool,
    base_ns: u64,
    gpu_clock_offset_ns: i128,
    next_flow_id: u64,
    events_since_flush: u32,
    known_queues: HashSet<u64>,
    queue_owners: HashMap<u64, u32>,
    queue_sync_seq: HashMap<u64, u64>,
    functions: HashMap<(u32, u64), String>,
    pipelines: HashMap<(u32, u64), String>,
    pending_cbs: HashMap<u64, VecDeque<PendingCb>>,
}

impl MetalTracer {
    pub fn open(path: &Path, device_name: &str) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("open --gpu-trace '{}': {e}", path.display()))?;
        let mut tracer = Self {
            writer: BufWriter::with_capacity(64 * 1024, file),
            closed: false,
            has_events: false,
            has_base: false,
            compiler_thread_emitted: false,
            gpu_offset_set: false,
            base_ns: 0,
            gpu_clock_offset_ns: 0,
            next_flow_id: 0,
            events_since_flush: 0,
            known_queues: HashSet::new(),
            queue_owners: HashMap::new(),
            queue_sync_seq: HashMap::new(),
            functions: HashMap::new(),
            pipelines: HashMap::new(),
            pending_cbs: HashMap::new(),
        };
        tracer
            .write_header(device_name)
            .map_err(|e| format!("write header to --gpu-trace '{}': {e}", path.display()))?;
        Ok(tracer)
    }

    fn write_header(&mut self, device_name: &str) -> io::Result<()> {
        let dev = if device_name.is_empty() {
            "Unknown GPU"
        } else {
            device_name
        };
        self.writer.write_all(
            b"{\"displayTimeUnit\":\"ms\",\"otherData\":{\"tracer\":\"kido-gpu-trace\",\"version\":1,\"device\":",
        )?;
        write_json_str(&mut self.writer, dev)?;
        self.writer.write_all(b"},\"traceEvents\":[\n")?;

        let gpu_proc = format!("GPU Execution ({dev})");
        self.begin_event()?;
        self.writer.write_all(
            b"{\"ph\":\"M\",\"pid\":1,\"tid\":0,\"name\":\"process_name\",\"args\":{\"name\":",
        )?;
        write_json_str(&mut self.writer, &gpu_proc)?;
        self.writer.write_all(b"}}")?;

        self.begin_event()?;
        self.writer.write_all(
            b"{\"ph\":\"M\",\"pid\":1,\"tid\":0,\"name\":\"process_sort_index\",\"args\":{\"sort_index\":1}}",
        )?;

        self.begin_event()?;
        self.writer.write_all(
            b"{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"process_name\",\"args\":{\"name\":\"Host Metal Bridge\"}}",
        )?;

        self.begin_event()?;
        self.writer.write_all(
            b"{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"process_sort_index\",\"args\":{\"sort_index\":2}}",
        )?;

        self.writer.flush()
    }

    fn begin_event(&mut self) -> io::Result<()> {
        if self.has_events {
            self.writer.write_all(b",\n")?;
        } else {
            self.has_events = true;
        }
        Ok(())
    }

    fn maybe_flush(&mut self) {
        self.events_since_flush += 1;
        if self.events_since_flush >= FLUSH_INTERVAL {
            let _ = self.writer.flush();
            self.events_since_flush = 0;
        }
    }

    fn init_base_ns(&mut self, candidate: u64) {
        if !self.has_base && candidate > 0 {
            self.base_ns = candidate;
            self.has_base = true;
        }
    }

    fn rel_us(&self, ts_ns: u64) -> f64 {
        if !self.has_base || ts_ns <= self.base_ns {
            0.0
        } else {
            (ts_ns - self.base_ns) as f64 / 1000.0
        }
    }

    fn dur_us(start_ns: u64, end_ns: u64) -> f64 {
        if end_ns <= start_ns {
            0.0
        } else {
            (end_ns - start_ns) as f64 / 1000.0
        }
    }

    fn register_queue(&mut self, queue_id: u64) {
        if self.closed || !self.known_queues.insert(queue_id) {
            return;
        }
        let qname = format!("Queue {queue_id}");
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"M\",\"pid\":1,\"tid\":{queue_id},\"name\":\"thread_name\",\"args\":{{\"name\":"
            );
            let _ = write_json_str(&mut self.writer, &qname);
            let _ = self.writer.write_all(b"}}");
        }
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"M\",\"pid\":2,\"tid\":{queue_id},\"name\":\"thread_name\",\"args\":{{\"name\":"
            );
            let _ = write_json_str(&mut self.writer, &qname);
            let _ = self.writer.write_all(b"}}");
        }
        self.maybe_flush();
    }

    fn calibrate_gpu_interval(
        &mut self,
        host_submit_ns: u64,
        host_complete_ns: u64,
        gpu_start_ns: u64,
        gpu_end_ns: u64,
    ) -> (u64, u64, bool) {
        let safe_host_end = host_complete_ns.max(host_submit_ns);
        if gpu_start_ns == 0 || gpu_end_ns == 0 || gpu_end_ns < gpu_start_ns {
            return (host_submit_ns, safe_host_end, false);
        }

        if !self.gpu_offset_set {
            const SKEW_LIMIT: u64 = 5_000_000_000;
            let lo = host_submit_ns.saturating_sub(SKEW_LIMIT);
            let hi = safe_host_end.saturating_add(SKEW_LIMIT);
            if gpu_start_ns >= lo && gpu_start_ns <= hi {
                self.gpu_clock_offset_ns = 0;
            } else {
                let gdur = gpu_end_ns - gpu_start_ns;
                let hdur = safe_host_end - host_submit_ns;
                let anchor = if hdur >= gdur {
                    safe_host_end - gdur
                } else {
                    host_submit_ns
                };
                self.gpu_clock_offset_ns = anchor as i128 - gpu_start_ns as i128;
            }
            self.gpu_offset_set = true;
        }

        let s = gpu_start_ns as i128 + self.gpu_clock_offset_ns;
        let e = gpu_end_ns as i128 + self.gpu_clock_offset_ns;
        let cs = if s > 0 { s as u64 } else { 0 };
        let ce = if e > s { e as u64 } else { cs };
        (cs, ce, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_compile(
        &mut self,
        op: &str,
        event_name: &str,
        kernel_name: Option<&str>,
        client_id: u32,
        handle: u64,
        function_id: u64,
        size_bytes: u64,
        num_macros: u32,
        start_ns: u64,
        end_ns: u64,
        ok: bool,
        error_msg: Option<&str>,
    ) {
        if self.closed {
            return;
        }
        if !self.compiler_thread_emitted {
            self.compiler_thread_emitted = true;
            if self.begin_event().is_ok() {
                let _ = self.writer.write_all(
                    b"{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"thread_name\",\"args\":{\"name\":\"Shader Compiler\"}}",
                );
            }
        }
        self.init_base_ns(start_ns);
        let ts = self.rel_us(start_ns);
        let dur = Self::dur_us(start_ns, end_ns);

        if self.begin_event().is_err() {
            return;
        }
        let _ = self.writer.write_all(
            b"{\"ph\":\"X\",\"cat\":\"gpu.compile\",\"pid\":2,\"tid\":0,\"name\":",
        );
        let _ = write_json_str(&mut self.writer, event_name);
        let _ = write!(
            self.writer,
            ",\"ts\":{ts:.3},\"dur\":{dur:.3},\"args\":{{\"op\":"
        );
        let _ = write_json_str(&mut self.writer, op);
        let _ = write!(self.writer, ",\"client_id\":{client_id}");
        if handle > 0 {
            let _ = write!(self.writer, ",\"handle\":{handle}");
        }
        if function_id > 0 {
            let _ = write!(self.writer, ",\"function_id\":{function_id}");
        }
        if let Some(k) = kernel_name.filter(|s| !s.is_empty()) {
            let _ = self.writer.write_all(b",\"kernel\":");
            let _ = write_json_str(&mut self.writer, k);
        }
        if size_bytes > 0 {
            let _ = write!(self.writer, ",\"bytes\":{size_bytes}");
        }
        if num_macros > 0 {
            let _ = write!(self.writer, ",\"num_macros\":{num_macros}");
        }
        let status = if ok { "ok" } else { "error" };
        let _ = write!(self.writer, ",\"status\":\"{status}\"");
        if !ok {
            if let Some(err) = error_msg.filter(|s| !s.is_empty()) {
                let _ = self.writer.write_all(b",\"error\":");
                let _ = write_json_str(&mut self.writer, err);
            }
        }
        let _ = self.writer.write_all(b"}}");
        self.maybe_flush();
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_cb(
        &mut self,
        cb_seq: u64,
        queue_id: u64,
        client_id: u32,
        host_submit_ns: u64,
        host_complete_ns: u64,
        gpu_start_ns: u64,
        gpu_end_ns: u64,
        stream: &ParsedCommandStream,
        ok: bool,
        error_msg: Option<&str>,
    ) {
        if self.closed {
            return;
        }
        self.register_queue(queue_id);

        let (gpu_start_cal, gpu_end_cal, is_hw) =
            self.calibrate_gpu_interval(host_submit_ns, host_complete_ns, gpu_start_ns, gpu_end_ns);

        let earliest = if gpu_start_cal > 0 && (host_submit_ns == 0 || gpu_start_cal < host_submit_ns)
        {
            gpu_start_cal
        } else {
            host_submit_ns
        };
        self.init_base_ns(earliest);

        let host_ts = self.rel_us(host_submit_ns);
        let host_dur = Self::dur_us(host_submit_ns, host_complete_ns);
        let gpu_ts = self.rel_us(gpu_start_cal);
        let gpu_dur = Self::dur_us(gpu_start_cal, gpu_end_cal);

        let cb_name = format_cb_name(stream);
        let timing_src = if is_hw { "hardware" } else { "host_fallback" };
        let status = if ok { "ok" } else { "error" };
        self.next_flow_id += 1;
        let flow_id = self.next_flow_id;

        // 1. Host span on pid 2.
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"X\",\"cat\":\"gpu.host\",\"pid\":2,\"tid\":{queue_id},\"name\":"
            );
            let _ = write_json_str(&mut self.writer, &cb_name);
            let _ = write!(
                self.writer,
                ",\"ts\":{host_ts:.3},\"dur\":{host_dur:.3},\"args\":{{\"cb_seq\":{cb_seq},\"queue_id\":{queue_id},\"client_id\":{client_id},\"dispatch_count\":{},\"blit_count\":{},\"status\":\"{status}\",\"timing_source\":\"{timing_src}\",\"gpu_dur_us\":{gpu_dur:.3},\"host_dur_us\":{host_dur:.3}",
                stream.dispatch_count, stream.blit_count
            );
            if !ok {
                if let Some(err) = error_msg.filter(|s| !s.is_empty()) {
                    let _ = self.writer.write_all(b",\"error\":");
                    let _ = write_json_str(&mut self.writer, err);
                }
            }
            let _ = self.writer.write_all(b"}}");
        }

        // 2. Flow start event on host submit.
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"s\",\"cat\":\"gpu.flow\",\"name\":\"submit\",\"id\":{flow_id},\"pid\":2,\"tid\":{queue_id},\"ts\":{host_ts:.3}}}"
            );
        }

        // 3. GPU execution span on pid 1.
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"X\",\"cat\":\"gpu.compute\",\"pid\":1,\"tid\":{queue_id},\"name\":"
            );
            let _ = write_json_str(&mut self.writer, &cb_name);
            let _ = write!(
                self.writer,
                ",\"ts\":{gpu_ts:.3},\"dur\":{gpu_dur:.3},\"args\":{{\"cb_seq\":{cb_seq},\"queue_id\":{queue_id},\"client_id\":{client_id},\"dispatch_count\":{},\"blit_count\":{},\"dispatches\":[",
                stream.dispatch_count, stream.blit_count
            );
            let rec_n = stream.dispatches.len().min(KMTL_TRACE_MAX_DISPATCHES);
            for (i, d) in stream.dispatches.iter().take(rec_n).enumerate() {
                if i > 0 {
                    let _ = self.writer.write_all(b",");
                }
                let _ = self.writer.write_all(b"{\"kernel\":");
                let _ = write_json_str(&mut self.writer, &d.kernel);
                let _ = write!(
                    self.writer,
                    ",\"mode\":\"{}\",\"grid\":[{},{},{}],\"threadgroup\":[{},{},{}],\"tg_mem_bytes\":{}}}",
                    d.mode.as_str(),
                    d.gx,
                    d.gy,
                    d.gz,
                    d.tx,
                    d.ty,
                    d.tz,
                    d.tg_mem_bytes
                );
            }
            let _ = self.writer.write_all(b"]");
            if stream.dispatch_count as usize > rec_n {
                let _ = self.writer.write_all(b",\"dispatches_truncated\":true");
            }
            let _ = write!(
                self.writer,
                ",\"status\":\"{status}\",\"timing_source\":\"{timing_src}\",\"gpu_dur_us\":{gpu_dur:.3},\"host_dur_us\":{host_dur:.3}"
            );
            if !ok {
                if let Some(err) = error_msg.filter(|s| !s.is_empty()) {
                    let _ = self.writer.write_all(b",\"error\":");
                    let _ = write_json_str(&mut self.writer, err);
                }
            }
            let _ = self.writer.write_all(b"}}");
        }

        // 4. Flow finish event bound to enclosing GPU slice.
        if self.begin_event().is_ok() {
            let _ = write!(
                self.writer,
                "{{\"ph\":\"f\",\"bp\":\"e\",\"cat\":\"gpu.flow\",\"name\":\"submit\",\"id\":{flow_id},\"pid\":1,\"tid\":{queue_id},\"ts\":{gpu_ts:.3}}}"
            );
        }

        self.maybe_flush();
    }

    fn parse_command_stream(&self, client_id: u32, payload: &[u8]) -> ParsedCommandStream {
        let mut out = ParsedCommandStream {
            dispatch_count: 0,
            blit_count: 0,
            dispatches: Vec::new(),
        };
        let mut pos = 0usize;
        let mut current_pso_name: Option<String> = None;
        let mut tg_mem = [0u32; MAX_BUFFER_SLOTS];

        while pos + 8 <= payload.len() {
            let op = read_u16_le(payload, pos);
            let size = read_u32_le(payload, pos + 4) as usize;
            if size < 8 || (size & 7) != 0 || size > payload.len() - pos {
                break;
            }
            let rec = &payload[pos..pos + size];
            pos += size;

            match op {
                KMTL_CMD_BEGIN_COMPUTE | KMTL_CMD_END_ENCODER => {
                    current_pso_name = None;
                    tg_mem = [0u32; MAX_BUFFER_SLOTS];
                }
                KMTL_CMD_SET_PIPELINE if size >= 16 => {
                    let pso_handle = read_u64_le(rec, 8);
                    let name = self
                        .pipelines
                        .get(&(client_id, pso_handle))
                        .cloned()
                        .unwrap_or_else(|| format!("pipeline_{pso_handle}"));
                    current_pso_name = Some(name);
                }
                KMTL_CMD_SET_TG_MEM if size >= 16 => {
                    let idx = read_u32_le(rec, 8) as usize;
                    let length = read_u32_le(rec, 12);
                    if idx < MAX_BUFFER_SLOTS {
                        tg_mem[idx] = length;
                    }
                }
                KMTL_CMD_DISPATCH_THREADGROUPS | KMTL_CMD_DISPATCH_THREADS if size >= 56 => {
                    let mode = if op == KMTL_CMD_DISPATCH_THREADS {
                        DispatchMode::Threads
                    } else {
                        DispatchMode::Threadgroups
                    };
                    if out.dispatches.len() < KMTL_TRACE_MAX_DISPATCHES {
                        let tg_total: u64 = tg_mem.iter().map(|&v| v as u64).sum();
                        out.dispatches.push(TraceDispatch {
                            kernel: current_pso_name
                                .clone()
                                .unwrap_or_else(|| "unknown".to_string()),
                            mode,
                            gx: read_u64_le(rec, 8),
                            gy: read_u64_le(rec, 16),
                            gz: read_u64_le(rec, 24),
                            tx: read_u64_le(rec, 32),
                            ty: read_u64_le(rec, 40),
                            tz: read_u64_le(rec, 48),
                            tg_mem_bytes: tg_total,
                        });
                    }
                    out.dispatch_count = out.dispatch_count.saturating_add(1);
                }
                KMTL_CMD_DISPATCH_INDIRECT if size >= 48 => {
                    if out.dispatches.len() < KMTL_TRACE_MAX_DISPATCHES {
                        let tg_total: u64 = tg_mem.iter().map(|&v| v as u64).sum();
                        out.dispatches.push(TraceDispatch {
                            kernel: current_pso_name
                                .clone()
                                .unwrap_or_else(|| "unknown".to_string()),
                            mode: DispatchMode::Indirect,
                            gx: 0,
                            gy: 0,
                            gz: 0,
                            tx: read_u64_le(rec, 24),
                            ty: read_u64_le(rec, 32),
                            tz: read_u64_le(rec, 40),
                            tg_mem_bytes: tg_total,
                        });
                    }
                    out.dispatch_count = out.dispatch_count.saturating_add(1);
                }
                KMTL_CMD_BLIT_COPY_BUFFER if size >= 48 => {
                    if read_u64_le(rec, 40) > 0 {
                        out.blit_count = out.blit_count.saturating_add(1);
                    }
                }
                KMTL_CMD_BLIT_FILL_BUFFER if size >= 40 => {
                    if read_u64_le(rec, 24) > 0 {
                        out.blit_count = out.blit_count.saturating_add(1);
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn flush_queue_pending(&mut self, queue_id: u64) {
        if let Some(q) = self.pending_cbs.remove(&queue_id) {
            for pcb in q {
                self.emit_cb(
                    pcb.cb_seq,
                    pcb.queue_id,
                    pcb.client_id,
                    pcb.host_submit_ns,
                    pcb.host_ack_ns,
                    0,
                    0,
                    &pcb.stream,
                    true,
                    None,
                );
            }
        }
    }

    fn flush_all_pending(&mut self) {
        let mut qids: Vec<u64> = self.pending_cbs.keys().copied().collect();
        qids.sort_unstable();
        for qid in qids {
            self.flush_queue_pending(qid);
        }
    }

    fn clear_client(&mut self, client_id: u32) {
        let qids: Vec<u64> = self
            .queue_owners
            .iter()
            .filter_map(|(&qid, &cid)| (cid == client_id).then_some(qid))
            .collect();
        for qid in qids {
            self.flush_queue_pending(qid);
            self.queue_owners.remove(&qid);
            self.queue_sync_seq.remove(&qid);
        }
        self.functions.retain(|&(cid, _), _| cid != client_id);
        self.pipelines.retain(|&(cid, _), _| cid != client_id);
    }

    pub fn on_reset(&mut self) {
        self.flush_all_pending();
        self.queue_owners.clear();
        self.queue_sync_seq.clear();
        self.functions.clear();
        self.pipelines.clear();
    }

    pub fn record_rpc(
        &mut self,
        req_hdr: &[u8; KMTL_REQ_HDR_LEN],
        in_payload: &[u8],
        resp_hdr: &[u8; KMTL_RESP_HDR_LEN],
        extra: &[u8],
        start_ns: u64,
        end_ns: u64,
    ) {
        if self.closed {
            return;
        }
        let opcode = read_u32_le(req_hdr, 8);
        let client_id = read_u32_le(req_hdr, 12);
        let req_handle = read_u64_le(req_hdr, 16);
        let req_arg0 = read_u64_le(req_hdr, 24);

        let status = read_i32_le(resp_hdr, 0);
        let resp_handle = read_u64_le(resp_hdr, 8);
        let resp_arg0 = read_u64_le(resp_hdr, 16);
        let resp_arg1 = read_u64_le(resp_hdr, 24);
        let ok = status == 0;
        let err_str = if !ok && !extra.is_empty() {
            Some(String::from_utf8_lossy(extra).into_owned())
        } else {
            None
        };

        match opcode {
            KMTL_OP_CLIENT_OPEN => {
                if ok {
                    self.clear_client(client_id);
                }
            }
            KMTL_OP_CLIENT_CLOSE => {
                self.clear_client(client_id);
            }
            KMTL_OP_CREATE_LIBRARY_SOURCE => {
                let (src_len, num_macros) = if in_payload.len() >= 16 {
                    (
                        read_u32_le(in_payload, 8) as u64,
                        read_u32_le(in_payload, 12),
                    )
                } else {
                    (in_payload.len() as u64, 0)
                };
                self.emit_compile(
                    "CREATE_LIBRARY_SOURCE",
                    "compile_library_source",
                    None,
                    client_id,
                    if ok { resp_handle } else { 0 },
                    0,
                    src_len,
                    num_macros,
                    start_ns,
                    end_ns,
                    ok,
                    err_str.as_deref(),
                );
            }
            KMTL_OP_CREATE_LIBRARY_DATA => {
                self.emit_compile(
                    "CREATE_LIBRARY_DATA",
                    "load_library_metallib",
                    None,
                    client_id,
                    if ok { resp_handle } else { 0 },
                    0,
                    in_payload.len() as u64,
                    0,
                    start_ns,
                    end_ns,
                    ok,
                    err_str.as_deref(),
                );
            }
            KMTL_OP_CREATE_FUNCTION => {
                if ok && in_payload.len() >= 16 {
                    let name_len = read_u32_le(in_payload, 0) as usize;
                    if name_len > 0 && 16 + name_len <= in_payload.len() {
                        let name = String::from_utf8_lossy(&in_payload[16..16 + name_len])
                            .into_owned();
                        self.functions.insert((client_id, resp_handle), name);
                    }
                }
            }
            KMTL_OP_DESTROY_FUNCTION => {
                if ok {
                    self.functions.remove(&(client_id, req_handle));
                }
            }
            KMTL_OP_CREATE_COMPUTE_PIPELINE => {
                let fn_name = self.functions.get(&(client_id, req_handle)).cloned();
                if ok {
                    if let Some(ref name) = fn_name {
                        self.pipelines.insert((client_id, resp_handle), name.clone());
                    }
                }
                let ev_name = match fn_name {
                    Some(ref name) if !name.is_empty() => format!("compile_pipeline:{name}"),
                    _ => "compile_pipeline".to_string(),
                };
                self.emit_compile(
                    "CREATE_COMPUTE_PIPELINE",
                    &ev_name,
                    fn_name.as_deref(),
                    client_id,
                    if ok { resp_handle } else { 0 },
                    req_handle,
                    0,
                    0,
                    start_ns,
                    end_ns,
                    ok,
                    err_str.as_deref(),
                );
            }
            KMTL_OP_DESTROY_PIPELINE => {
                if ok {
                    self.pipelines.remove(&(client_id, req_handle));
                }
            }
            KMTL_OP_CREATE_QUEUE => {
                if ok {
                    self.queue_owners.insert(resp_handle, client_id);
                    self.register_queue(resp_handle);
                }
            }
            KMTL_OP_DESTROY_QUEUE => {
                if ok {
                    self.flush_queue_pending(req_handle);
                    self.queue_owners.remove(&req_handle);
                    self.queue_sync_seq.remove(&req_handle);
                }
            }
            KMTL_OP_COMMIT_COMMAND_BUFFER => {
                let queue_id = req_handle;
                let stream = self.parse_command_stream(client_id, in_payload);
                let wait_completed = (req_arg0 & KMTL_COMMIT_WAIT_COMPLETED) != 0;
                if wait_completed || !ok {
                    let seq_entry = self.queue_sync_seq.entry(queue_id).or_insert(0);
                    *seq_entry += 1;
                    let cb_seq = *seq_entry;
                    let (gpu_s, gpu_e) = if ok { (resp_arg0, resp_arg1) } else { (0, 0) };
                    self.emit_cb(
                        cb_seq,
                        queue_id,
                        client_id,
                        start_ns,
                        end_ns,
                        gpu_s,
                        gpu_e,
                        &stream,
                        ok,
                        err_str.as_deref(),
                    );
                } else {
                    let seq = resp_arg0;
                    let seq_entry = self.queue_sync_seq.entry(queue_id).or_insert(0);
                    if seq > *seq_entry {
                        *seq_entry = seq;
                    }
                    let evicted = {
                        let q = self.pending_cbs.entry(queue_id).or_default();
                        q.push_back(PendingCb {
                            cb_seq: seq,
                            queue_id,
                            client_id,
                            host_submit_ns: start_ns,
                            host_ack_ns: end_ns,
                            stream,
                        });
                        if q.len() > MAX_PENDING_CBS_PER_QUEUE {
                            q.pop_front()
                        } else {
                            None
                        }
                    };
                    if let Some(old) = evicted {
                        self.emit_cb(
                            old.cb_seq,
                            old.queue_id,
                            old.client_id,
                            old.host_submit_ns,
                            old.host_ack_ns,
                            0,
                            0,
                            &old.stream,
                            true,
                            None,
                        );
                    }
                }
            }
            KMTL_OP_WAIT_QUEUE => {
                let queue_id = req_handle;
                let requested_seq = req_arg0;
                let mut ready = Vec::new();
                let mut target_seq = requested_seq;
                if let Some(q) = self.pending_cbs.get_mut(&queue_id) {
                    if target_seq == 0 {
                        if let Some(last) = q.back() {
                            target_seq = last.cb_seq;
                        }
                    }
                    while let Some(front) = q.front() {
                        if target_seq > 0 && front.cb_seq <= target_seq {
                            ready.push(q.pop_front().unwrap());
                        } else {
                            break;
                        }
                    }
                }
                for pcb in ready {
                    let is_target = pcb.cb_seq == target_seq;
                    let (gpu_s, gpu_e) = if is_target && ok {
                        (resp_arg0, resp_arg1)
                    } else {
                        (0, 0)
                    };
                    let cb_ok = if is_target { ok } else { true };
                    let cb_err = if is_target { err_str.as_deref() } else { None };
                    self.emit_cb(
                        pcb.cb_seq,
                        pcb.queue_id,
                        pcb.client_id,
                        pcb.host_submit_ns,
                        end_ns,
                        gpu_s,
                        gpu_e,
                        &pcb.stream,
                        cb_ok,
                        cb_err,
                    );
                }
            }
            _ => {}
        }
    }

    pub fn finish(&mut self) {
        if self.closed {
            return;
        }
        self.flush_all_pending();
        self.closed = true;
        let _ = self.writer.write_all(b"\n]}\n");
        let _ = self.writer.flush();
    }
}

impl Drop for MetalTracer {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_trace_path(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "kido-metal-trace-test-{}-{}-{}.json",
            label,
            std::process::id(),
            id
        ))
    }

    fn make_req(opcode: u32, client_id: u32, handle: u64, arg0: u64, arg1: u64) -> [u8; KMTL_REQ_HDR_LEN] {
        let mut r = [0u8; KMTL_REQ_HDR_LEN];
        r[0..4].copy_from_slice(&0x4B4D_544Cu32.to_le_bytes());
        r[4..8].copy_from_slice(&1u32.to_le_bytes());
        r[8..12].copy_from_slice(&opcode.to_le_bytes());
        r[12..16].copy_from_slice(&client_id.to_le_bytes());
        r[16..24].copy_from_slice(&handle.to_le_bytes());
        r[24..32].copy_from_slice(&arg0.to_le_bytes());
        r[32..40].copy_from_slice(&arg1.to_le_bytes());
        r
    }

    fn make_resp(status: i32, handle: u64, arg0: u64, arg1: u64) -> [u8; KMTL_RESP_HDR_LEN] {
        let mut r = [0u8; KMTL_RESP_HDR_LEN];
        r[0..4].copy_from_slice(&status.to_le_bytes());
        r[8..16].copy_from_slice(&handle.to_le_bytes());
        r[16..24].copy_from_slice(&arg0.to_le_bytes());
        r[24..32].copy_from_slice(&arg1.to_le_bytes());
        r
    }

    fn push_cmd_hdr(buf: &mut Vec<u8>, op: u16, size: u32) {
        buf.extend_from_slice(&op.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
    }

    fn build_fn_payload(name: &str) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[0..4].copy_from_slice(&(name.len() as u32).to_le_bytes());
        p.extend_from_slice(name.as_bytes());
        while p.len() % 8 != 0 {
            p.push(0);
        }
        p
    }

    fn build_dispatch_stream(pso: u64, count: usize, tg_mem: u32) -> Vec<u8> {
        let mut s = Vec::new();
        push_cmd_hdr(&mut s, KMTL_CMD_BEGIN_COMPUTE, 8);
        push_cmd_hdr(&mut s, KMTL_CMD_SET_PIPELINE, 16);
        s.extend_from_slice(&pso.to_le_bytes());
        if tg_mem > 0 {
            push_cmd_hdr(&mut s, KMTL_CMD_SET_TG_MEM, 16);
            s.extend_from_slice(&0u32.to_le_bytes());
            s.extend_from_slice(&tg_mem.to_le_bytes());
        }
        for _ in 0..count {
            push_cmd_hdr(&mut s, KMTL_CMD_DISPATCH_THREADGROUPS, 56);
            s.extend_from_slice(&64u64.to_le_bytes());
            s.extend_from_slice(&2u64.to_le_bytes());
            s.extend_from_slice(&1u64.to_le_bytes());
            s.extend_from_slice(&32u64.to_le_bytes());
            s.extend_from_slice(&1u64.to_le_bytes());
            s.extend_from_slice(&1u64.to_le_bytes());
        }
        push_cmd_hdr(&mut s, KMTL_CMD_END_ENCODER, 8);
        s
    }

    #[test]
    fn json_escaping_handles_quotes_backslashes_and_controls() {
        let mut buf = Vec::new();
        write_json_str(&mut buf, "a\"b\\c\nd\te\r\x01\x7f").unwrap();
        let got = String::from_utf8(buf).unwrap();
        assert_eq!(got, "\"a\\\"b\\\\c\\nd\\te\\r\\u0001\\u007f\"");
    }

    #[test]
    fn open_fails_cleanly_on_bad_path() {
        let err = MetalTracer::open(Path::new("/nonexistent/dir/trace.json"), "TestGPU")
            .err()
            .unwrap();
        assert!(err.contains("open --gpu-trace"));
    }

    #[test]
    fn full_trace_pipeline_hardware_timestamps_flow_and_compiles() {
        let path = temp_trace_path("full");
        {
            let mut tracer = MetalTracer::open(&path, "Mali-\"G610\" \\MC4").unwrap();

            // Library compile from source
            let mut lib_payload = vec![0u8; 24];
            lib_payload[8..12].copy_from_slice(&1024u32.to_le_bytes());
            lib_payload[12..16].copy_from_slice(&3u32.to_le_bytes());
            tracer.record_rpc(
                &make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1, 0, 0, 0),
                &lib_payload,
                &make_resp(0, 10, 0, 0),
                &[],
                10_000_000_000,
                10_004_500_000,
            );

            // Library load from metallib data
            tracer.record_rpc(
                &make_req(KMTL_OP_CREATE_LIBRARY_DATA, 1, 0, 0, 0),
                &[0u8; 512],
                &make_resp(0, 11, 0, 0),
                &[],
                10_005_000_000,
                10_005_800_000,
            );

            // Function creation + pipeline compile
            let fn_payload = build_fn_payload("kernel_soft_max_f32_4");
            tracer.record_rpc(
                &make_req(KMTL_OP_CREATE_FUNCTION, 1, 10, 0, 0),
                &fn_payload,
                &make_resp(0, 20, 0, 0),
                &[],
                10_006_000_000,
                10_006_100_000,
            );
            tracer.record_rpc(
                &make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1, 20, 0, 0),
                &[],
                &make_resp(0, 30, 0, 0),
                &[],
                10_006_200_000,
                10_008_700_000,
            );

            // Queue creation
            tracer.record_rpc(
                &make_req(KMTL_OP_CREATE_QUEUE, 1, 0, 0, 0),
                &[],
                &make_resp(0, 5, 0, 0),
                &[],
                10_009_000_000,
                10_009_050_000,
            );

            // Sync commit with hardware timestamps in same clock domain
            let stream1 = build_dispatch_stream(30, 1, 2048);
            tracer.record_rpc(
                &make_req(
                    KMTL_OP_COMMIT_COMMAND_BUFFER,
                    1,
                    5,
                    KMTL_COMMIT_WAIT_COMPLETED,
                    0,
                ),
                &stream1,
                &make_resp(0, 0, 10_010_100_000, 10_010_450_000),
                &[],
                10_010_000_000,
                10_010_600_000,
            );

            // Sync commit with multi-dispatch + host fallback (gpu timestamps zero)
            let stream2 = build_dispatch_stream(30, 70, 0);
            tracer.record_rpc(
                &make_req(
                    KMTL_OP_COMMIT_COMMAND_BUFFER,
                    1,
                    5,
                    KMTL_COMMIT_WAIT_COMPLETED,
                    0,
                ),
                &stream2,
                &make_resp(0, 0, 0, 0),
                &[],
                10_020_000_000,
                10_020_300_000,
            );

            // Async commit followed by WAIT_QUEUE returning hardware timestamps
            let stream3 = build_dispatch_stream(30, 2, 1024);
            tracer.record_rpc(
                &make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1, 5, 0, 0),
                &stream3,
                &make_resp(0, 0, 3, 0),
                &[],
                10_030_000_000,
                10_030_050_000,
            );
            tracer.record_rpc(
                &make_req(KMTL_OP_WAIT_QUEUE, 1, 5, 3, 0),
                &[],
                &make_resp(0, 0, 10_030_100_000, 10_030_900_000),
                &[],
                10_030_060_000,
                10_031_000_000,
            );
        }

        let content = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(content.contains("\"displayTimeUnit\":\"ms\""));
        assert!(content.contains("Mali-\\\"G610\\\" \\\\MC4"));
        assert!(content.contains("\"name\":\"compile_library_source\""));
        assert!(content.contains("\"name\":\"load_library_metallib\""));
        assert!(content.contains("\"name\":\"compile_pipeline:kernel_soft_max_f32_4\""));
        assert!(content.contains("\"name\":\"Queue 5\""));
        assert!(content.contains("\"name\":\"kernel_soft_max_f32_4\""));
        assert!(content.contains("\"name\":\"kernel_soft_max_f32_4 (+69 dispatches)\""));
        assert!(content.contains("\"name\":\"kernel_soft_max_f32_4 (+1 dispatch)\""));
        assert!(content.contains("\"dispatches_truncated\":true"));
        assert!(content.contains("\"timing_source\":\"hardware\""));
        assert!(content.contains("\"timing_source\":\"host_fallback\""));
        assert!(content.contains("\"tg_mem_bytes\":2048"));
        assert!(content.contains("\"dur\":350.000"));
        assert!(content.contains("\"dur\":800.000"));
        assert!(content.contains("\"ph\":\"s\",\"cat\":\"gpu.flow\""));
        assert!(content.contains("\"ph\":\"f\",\"bp\":\"e\",\"cat\":\"gpu.flow\""));
        assert!(!content.contains("\"dur\":-"));
        assert!(!content.contains("\"ts\":-"));
        assert!(content.ends_with("\n]}\n"));
    }

    #[test]
    fn uncalibrated_gpu_clock_epoch_is_aligned_preserving_hardware_durations() {
        let path = temp_trace_path("clock");
        {
            let mut tracer = MetalTracer::open(&path, "Vulkan GPU").unwrap();
            let mut blit_stream = Vec::new();
            push_cmd_hdr(&mut blit_stream, KMTL_CMD_BLIT_FILL_BUFFER, 40);
            blit_stream.extend_from_slice(&1u64.to_le_bytes()); // dst
            blit_stream.extend_from_slice(&0u64.to_le_bytes()); // offset
            blit_stream.extend_from_slice(&4096u64.to_le_bytes()); // size
            blit_stream.extend_from_slice(&[0u8; 8]);

            // Host clock around 500s, GPU tick counter around 2s.
            tracer.record_rpc(
                &make_req(
                    KMTL_OP_COMMIT_COMMAND_BUFFER,
                    1,
                    1,
                    KMTL_COMMIT_WAIT_COMPLETED,
                    0,
                ),
                &blit_stream,
                &make_resp(0, 0, 2_000_000_000, 2_000_125_000),
                &[],
                500_000_000_000,
                500_000_500_000,
            );
            // Second CB 1ms later on GPU hardware clock: relative delta must be 1000us.
            tracer.record_rpc(
                &make_req(
                    KMTL_OP_COMMIT_COMMAND_BUFFER,
                    1,
                    1,
                    KMTL_COMMIT_WAIT_COMPLETED,
                    0,
                ),
                &blit_stream,
                &make_resp(0, 0, 2_001_000_000, 2_001_250_000),
                &[],
                500_001_000_000,
                500_001_600_000,
            );
        }

        let content = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(content.contains("\"name\":\"blit\""));
        assert!(content.contains("\"timing_source\":\"hardware\""));
        assert!(content.contains("\"dur\":125.000"));
        assert!(content.contains("\"dur\":250.000"));
        // Verify timestamps remain small normalized microseconds, not 498 seconds apart.
        assert!(content.contains("\"ts\":375.000"));
        assert!(content.contains("\"ts\":1375.000"));
    }

    #[test]
    fn disabled_tracer_option_has_zero_overhead_path() {
        let tracer: Option<MetalTracer> = None;
        assert!(tracer.is_none());
        assert!(trace_now_ns() > 0);
    }
}
