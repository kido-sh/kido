/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_trace.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum {
  KMTL_TRACE_MAX_QUEUES = 4096,
  KMTL_TRACE_FLUSH_INTERVAL = 32,
};

struct kmtl_tracer {
  FILE *fp;
  bool closed;
  bool has_events;
  bool has_base;
  bool compiler_thread_emitted;
  bool gpu_offset_set;
  uint64_t base_ns;
  __int128 gpu_clock_offset_ns;
  uint64_t next_flow_id;
  uint32_t events_since_flush;
  uint64_t *known_queues;
  size_t known_queue_count;
  size_t known_queue_cap;
};

uint64_t kmtl_trace_now_ns(void) {
#if defined(__APPLE__)
  return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static size_t valid_utf8_len(const unsigned char *s, size_t rem) {
  if (rem == 0) return 0;
  unsigned char c0 = s[0];
  if (c0 < 0x80) return 1;
  if (c0 >= 0xC2 && c0 <= 0xDF && rem >= 2) {
    if ((s[1] & 0xC0) == 0x80) return 2;
  } else if (c0 >= 0xE0 && c0 <= 0xEF && rem >= 3) {
    unsigned char c1 = s[1], c2 = s[2];
    if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80) {
      if (c0 == 0xE0 && c1 < 0xA0) return 0;
      if (c0 == 0xED && c1 >= 0xA0) return 0;
      return 3;
    }
  } else if (c0 >= 0xF0 && c0 <= 0xF4 && rem >= 4) {
    unsigned char c1 = s[1], c2 = s[2], c3 = s[3];
    if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80 && (c3 & 0xC0) == 0x80) {
      if (c0 == 0xF0 && c1 < 0x90) return 0;
      if (c0 == 0xF4 && c1 >= 0x90) return 0;
      return 4;
    }
  }
  return 0;
}

static void write_json_str(FILE *fp, const char *s) {
  fputc('"', fp);
  if (s) {
    const unsigned char *p = (const unsigned char *)s;
    size_t len = strlen(s);
    size_t i = 0;
    while (i < len) {
      unsigned char c = p[i];
      switch (c) {
      case '"':
        fputs("\\\"", fp);
        i++;
        break;
      case '\\':
        fputs("\\\\", fp);
        i++;
        break;
      case '\b':
        fputs("\\b", fp);
        i++;
        break;
      case '\f':
        fputs("\\f", fp);
        i++;
        break;
      case '\n':
        fputs("\\n", fp);
        i++;
        break;
      case '\r':
        fputs("\\r", fp);
        i++;
        break;
      case '\t':
        fputs("\\t", fp);
        i++;
        break;
      default:
        if (c < 0x20 || c == 0x7F) {
          fprintf(fp, "\\u%04x", (unsigned)c);
          i++;
        } else if (c < 0x80) {
          fputc((int)c, fp);
          i++;
        } else {
          size_t ulen = valid_utf8_len(p + i, len - i);
          if (ulen > 0) {
            fwrite(p + i, 1, ulen, fp);
            i += ulen;
          } else {
            fprintf(fp, "\\u%04x", (unsigned)c);
            i++;
          }
        }
        break;
      }
    }
  }
  fputc('"', fp);
}

static void begin_event(kmtl_tracer_t *t) {
  if (t->has_events) {
    fputs(",\n", t->fp);
  } else {
    t->has_events = true;
  }
}

static void maybe_flush(kmtl_tracer_t *t) {
  t->events_since_flush++;
  if (t->events_since_flush >= KMTL_TRACE_FLUSH_INTERVAL) {
    fflush(t->fp);
    t->events_since_flush = 0;
  }
}

static void init_base_ns(kmtl_tracer_t *t, uint64_t candidate_ns) {
  if (!t->has_base && candidate_ns > 0) {
    t->base_ns = candidate_ns;
    t->has_base = true;
  }
}

static double rel_us(const kmtl_tracer_t *t, uint64_t ts_ns) {
  if (!t->has_base || ts_ns <= t->base_ns) return 0.0;
  return (double)(ts_ns - t->base_ns) / 1000.0;
}

static double dur_us(uint64_t start_ns, uint64_t end_ns) {
  if (end_ns <= start_ns) return 0.0;
  return (double)(end_ns - start_ns) / 1000.0;
}

static const char *dispatch_mode_name(kmtl_dispatch_mode_t m) {
  switch (m) {
  case KMTL_DISPATCH_THREADS:
    return "threads";
  case KMTL_DISPATCH_INDIRECT:
    return "indirect";
  case KMTL_DISPATCH_THREADGROUPS:
  default:
    return "threadgroups";
  }
}

static void format_cb_name(const kmtl_trace_cb_t *cb, char *out, size_t out_len) {
  if (cb->dispatch_count == 0) {
    if (cb->draw_count > 0 || cb->render_pass_count > 0) {
      if (cb->draw_count == 1) {
        snprintf(out, out_len, "render (1 draw)");
      } else {
        snprintf(out, out_len, "render (%u draws)", cb->draw_count);
      }
      return;
    }
    snprintf(out, out_len, "%s", cb->blit_count > 0 ? "blit" : "empty_command_buffer");
    return;
  }
  const char *first =
      (cb->recorded_dispatches > 0 && cb->dispatches[0].kernel[0] != '\0')
          ? cb->dispatches[0].kernel
          : "compute_dispatch";
  if (cb->dispatch_count == 1) {
    snprintf(out, out_len, "%s", first);
  } else if (cb->dispatch_count == 2) {
    snprintf(out, out_len, "%s (+1 dispatch)", first);
  } else {
    snprintf(out, out_len, "%s (+%u dispatches)", first, cb->dispatch_count - 1u);
  }
}

static void calibrate_gpu_interval(kmtl_tracer_t *t,
                                   uint64_t host_submit_ns,
                                   uint64_t host_complete_ns,
                                   uint64_t gpu_start_ns,
                                   uint64_t gpu_end_ns,
                                   uint64_t *out_start_ns,
                                   uint64_t *out_end_ns,
                                   bool *out_hardware) {
  uint64_t safe_host_end = host_complete_ns >= host_submit_ns ? host_complete_ns : host_submit_ns;
  if (gpu_start_ns == 0 || gpu_end_ns == 0 || gpu_end_ns < gpu_start_ns) {
    *out_start_ns = host_submit_ns;
    *out_end_ns = safe_host_end;
    *out_hardware = false;
    return;
  }

  *out_hardware = true;
  if (!t->gpu_offset_set) {
    const uint64_t skew_limit = 5000000000ULL;
    uint64_t lo = host_submit_ns > skew_limit ? host_submit_ns - skew_limit : 0;
    uint64_t hi = (UINT64_MAX - safe_host_end > skew_limit) ? safe_host_end + skew_limit : UINT64_MAX;
    if (gpu_start_ns >= lo && gpu_start_ns <= hi) {
      t->gpu_clock_offset_ns = 0;
    } else {
      uint64_t gdur = gpu_end_ns - gpu_start_ns;
      uint64_t hdur = safe_host_end - host_submit_ns;
      uint64_t anchor = hdur >= gdur ? (safe_host_end - gdur) : host_submit_ns;
      t->gpu_clock_offset_ns = (__int128)anchor - (__int128)gpu_start_ns;
    }
    t->gpu_offset_set = true;
  }

  __int128 s = (__int128)gpu_start_ns + t->gpu_clock_offset_ns;
  __int128 e = (__int128)gpu_end_ns + t->gpu_clock_offset_ns;
  uint64_t cs = s > 0 ? (uint64_t)s : 0;
  uint64_t ce = e > s ? (uint64_t)e : cs;
  *out_start_ns = cs;
  *out_end_ns = ce;
}

kmtl_tracer_t *kmtl_tracer_open(const char *path,
                                const char *device_name,
                                char *errbuf,
                                size_t errbuf_len) {
  if (!path || path[0] == '\0') {
    if (errbuf && errbuf_len > 0) snprintf(errbuf, errbuf_len, "empty trace path");
    errno = EINVAL;
    return NULL;
  }

  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) {
    int saved = errno;
    if (errbuf && errbuf_len > 0) {
      snprintf(errbuf, errbuf_len, "open %s: %s", path, strerror(saved));
    }
    errno = saved;
    return NULL;
  }

  FILE *fp = fdopen(fd, "wb");
  if (!fp) {
    int saved = errno;
    close(fd);
    if (errbuf && errbuf_len > 0) {
      snprintf(errbuf, errbuf_len, "fdopen %s: %s", path, strerror(saved));
    }
    errno = saved;
    return NULL;
  }

  kmtl_tracer_t *t = calloc(1, sizeof(*t));
  if (!t) {
    fclose(fp);
    if (errbuf && errbuf_len > 0) snprintf(errbuf, errbuf_len, "out of memory");
    errno = ENOMEM;
    return NULL;
  }
  t->fp = fp;

  const char *dev = (device_name && device_name[0] != '\0') ? device_name : "Apple Silicon GPU";
  fputs("{\"displayTimeUnit\":\"ms\",\"otherData\":{\"tracer\":\"kido-gpu-trace\",\"version\":1,\"device\":", fp);
  write_json_str(fp, dev);
  fputs("},\"traceEvents\":[\n", fp);

  char gpu_proc[192];
  snprintf(gpu_proc, sizeof(gpu_proc), "GPU Execution (%s)", dev);

  begin_event(t);
  fputs("{\"ph\":\"M\",\"pid\":1,\"tid\":0,\"name\":\"process_name\",\"args\":{\"name\":", fp);
  write_json_str(fp, gpu_proc);
  fputs("}}", fp);

  begin_event(t);
  fputs("{\"ph\":\"M\",\"pid\":1,\"tid\":0,\"name\":\"process_sort_index\",\"args\":{\"sort_index\":1}}", fp);

  begin_event(t);
  fputs("{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"process_name\",\"args\":{\"name\":\"Host Metal Bridge\"}}", fp);

  begin_event(t);
  fputs("{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"process_sort_index\",\"args\":{\"sort_index\":2}}", fp);

  fflush(fp);
  if (ferror(fp)) {
    int saved = errno ? errno : EIO;
    if (errbuf && errbuf_len > 0) {
      snprintf(errbuf, errbuf_len, "write header to %s: %s", path, strerror(saved));
    }
    fclose(fp);
    free(t);
    errno = saved;
    return NULL;
  }
  return t;
}

void kmtl_tracer_register_queue(kmtl_tracer_t *t, uint64_t queue_id) {
  if (!t || t->closed || !t->fp) return;
  for (size_t i = 0; i < t->known_queue_count; i++) {
    if (t->known_queues[i] == queue_id) return;
  }
  if (t->known_queue_count < KMTL_TRACE_MAX_QUEUES) {
    if (t->known_queue_count == t->known_queue_cap) {
      size_t next_cap = t->known_queue_cap ? t->known_queue_cap * 2 : 16;
      uint64_t *grown = realloc(t->known_queues, next_cap * sizeof(uint64_t));
      if (grown) {
        t->known_queues = grown;
        t->known_queue_cap = next_cap;
      }
    }
    if (t->known_queue_count < t->known_queue_cap) {
      t->known_queues[t->known_queue_count++] = queue_id;
    }
  }

  char qname[48];
  snprintf(qname, sizeof(qname), "Queue %" PRIu64, queue_id);

  begin_event(t);
  fprintf(t->fp, "{\"ph\":\"M\",\"pid\":1,\"tid\":%" PRIu64 ",\"name\":\"thread_name\",\"args\":{\"name\":", queue_id);
  write_json_str(t->fp, qname);
  fputs("}}", t->fp);

  begin_event(t);
  fprintf(t->fp, "{\"ph\":\"M\",\"pid\":2,\"tid\":%" PRIu64 ",\"name\":\"thread_name\",\"args\":{\"name\":", queue_id);
  write_json_str(t->fp, qname);
  fputs("}}", t->fp);

  maybe_flush(t);
}

void kmtl_tracer_record_compile(kmtl_tracer_t *t,
                                const char *op,
                                const char *event_name,
                                const char *kernel_name,
                                uint32_t client_id,
                                uint64_t obj_id,
                                uint64_t aux_id,
                                uint64_t size_bytes,
                                uint32_t num_macros,
                                uint64_t start_ns,
                                uint64_t end_ns,
                                bool ok,
                                const char *error_msg) {
  if (!t || t->closed || !t->fp) return;

  if (!t->compiler_thread_emitted) {
    t->compiler_thread_emitted = true;
    begin_event(t);
    fputs("{\"ph\":\"M\",\"pid\":2,\"tid\":0,\"name\":\"thread_name\",\"args\":{\"name\":\"Shader Compiler\"}}", t->fp);
  }

  init_base_ns(t, start_ns);
  double ts = rel_us(t, start_ns);
  double dur = dur_us(start_ns, end_ns);

  begin_event(t);
  fputs("{\"ph\":\"X\",\"cat\":\"gpu.compile\",\"pid\":2,\"tid\":0,\"name\":", t->fp);
  write_json_str(t->fp, event_name && event_name[0] ? event_name : "compile");
  fprintf(t->fp, ",\"ts\":%.3f,\"dur\":%.3f,\"args\":{\"op\":", ts, dur);
  write_json_str(t->fp, op ? op : "");
  fprintf(t->fp, ",\"client_id\":%" PRIu32, client_id);
  if (obj_id > 0) {
    fprintf(t->fp, ",\"handle\":%" PRIu64, obj_id);
  }
  if (aux_id > 0) {
    fprintf(t->fp, ",\"function_id\":%" PRIu64, aux_id);
  }
  if (kernel_name && kernel_name[0] != '\0') {
    fputs(",\"kernel\":", t->fp);
    write_json_str(t->fp, kernel_name);
  }
  if (size_bytes > 0) {
    fprintf(t->fp, ",\"bytes\":%" PRIu64, size_bytes);
  }
  if (num_macros > 0) {
    fprintf(t->fp, ",\"num_macros\":%" PRIu32, num_macros);
  }
  fprintf(t->fp, ",\"status\":\"%s\"", ok ? "ok" : "error");
  if (!ok && error_msg && error_msg[0] != '\0') {
    fputs(",\"error\":", t->fp);
    write_json_str(t->fp, error_msg);
  }
  fputs("}}", t->fp);

  maybe_flush(t);
}

void kmtl_tracer_record_cb(kmtl_tracer_t *t, const kmtl_trace_cb_t *cb) {
  if (!t || t->closed || !t->fp || !cb) return;

  kmtl_tracer_register_queue(t, cb->queue_id);

  uint64_t gpu_start_cal = 0, gpu_end_cal = 0;
  bool is_hw = false;
  calibrate_gpu_interval(t,
                         cb->host_submit_ns,
                         cb->host_complete_ns,
                         cb->gpu_start_ns,
                         cb->gpu_end_ns,
                         &gpu_start_cal,
                         &gpu_end_cal,
                         &is_hw);

  uint64_t earliest = cb->host_submit_ns;
  if (gpu_start_cal > 0 && (earliest == 0 || gpu_start_cal < earliest)) {
    earliest = gpu_start_cal;
  }
  init_base_ns(t, earliest);

  double host_ts = rel_us(t, cb->host_submit_ns);
  double host_dur = dur_us(cb->host_submit_ns, cb->host_complete_ns);
  double gpu_ts = rel_us(t, gpu_start_cal);
  double gpu_dur = dur_us(gpu_start_cal, gpu_end_cal);

  char cb_name[200];
  format_cb_name(cb, cb_name, sizeof(cb_name));
  const char *timing_src = is_hw ? "hardware" : "host_fallback";
  const char *status_str = cb->ok ? "ok" : "error";
  uint64_t flow_id = ++t->next_flow_id;

  /* 1. Host submission-to-completion span on pid 2. */
  begin_event(t);
  fprintf(t->fp, "{\"ph\":\"X\",\"cat\":\"gpu.host\",\"pid\":2,\"tid\":%" PRIu64 ",\"name\":", cb->queue_id);
  write_json_str(t->fp, cb_name);
  fprintf(t->fp,
          ",\"ts\":%.3f,\"dur\":%.3f,\"args\":{\"cb_seq\":%" PRIu64
          ",\"queue_id\":%" PRIu64 ",\"client_id\":%" PRIu32
          ",\"dispatch_count\":%" PRIu32 ",\"blit_count\":%" PRIu32,
          host_ts, host_dur, cb->cb_seq, cb->queue_id, cb->client_id,
          cb->dispatch_count, cb->blit_count);
  if (cb->render_pass_count > 0 || cb->draw_count > 0) {
    fprintf(t->fp, ",\"render_pass_count\":%" PRIu32 ",\"draw_count\":%" PRIu32,
            cb->render_pass_count, cb->draw_count);
  }
  fprintf(t->fp,
          ",\"status\":\"%s\",\"timing_source\":\"%s\",\"gpu_dur_us\":%.3f,\"host_dur_us\":%.3f",
          status_str, timing_src, gpu_dur, host_dur);
  if (!cb->ok && cb->error_msg[0] != '\0') {
    fputs(",\"error\":", t->fp);
    write_json_str(t->fp, cb->error_msg);
  }
  fputs("}}", t->fp);

  /* 2. Flow start event on host submit. */
  begin_event(t);
  fprintf(t->fp,
          "{\"ph\":\"s\",\"cat\":\"gpu.flow\",\"name\":\"submit\",\"id\":%" PRIu64
          ",\"pid\":2,\"tid\":%" PRIu64 ",\"ts\":%.3f}",
          flow_id, cb->queue_id, host_ts);

  /* 3. GPU execution span on pid 1. */
  begin_event(t);
  const char *gpu_cat = (cb->dispatch_count == 0 && (cb->render_pass_count > 0 || cb->draw_count > 0))
                            ? "gpu.render"
                            : "gpu.compute";
  fprintf(t->fp, "{\"ph\":\"X\",\"cat\":\"%s\",\"pid\":1,\"tid\":%" PRIu64 ",\"name\":", gpu_cat, cb->queue_id);
  write_json_str(t->fp, cb_name);
  fprintf(t->fp,
          ",\"ts\":%.3f,\"dur\":%.3f,\"args\":{\"cb_seq\":%" PRIu64
          ",\"queue_id\":%" PRIu64 ",\"client_id\":%" PRIu32
          ",\"dispatch_count\":%" PRIu32 ",\"blit_count\":%" PRIu32,
          gpu_ts, gpu_dur, cb->cb_seq, cb->queue_id, cb->client_id,
          cb->dispatch_count, cb->blit_count);
  if (cb->render_pass_count > 0 || cb->draw_count > 0) {
    fprintf(t->fp, ",\"render_pass_count\":%" PRIu32 ",\"draw_count\":%" PRIu32,
            cb->render_pass_count, cb->draw_count);
  }
  fputs(",\"dispatches\":[", t->fp);

  uint32_t rec_n = cb->recorded_dispatches;
  if (rec_n > KMTL_TRACE_MAX_DISPATCHES) rec_n = KMTL_TRACE_MAX_DISPATCHES;
  for (uint32_t i = 0; i < rec_n; i++) {
    const kmtl_trace_dispatch_t *d = &cb->dispatches[i];
    if (i > 0) fputc(',', t->fp);
    fputs("{\"kernel\":", t->fp);
    write_json_str(t->fp, d->kernel[0] ? d->kernel : "unknown");
    fprintf(t->fp,
            ",\"mode\":\"%s\",\"grid\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64
            "],\"threadgroup\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64
            "],\"tg_mem_bytes\":%" PRIu64 "}",
            dispatch_mode_name(d->mode), d->gx, d->gy, d->gz, d->tx, d->ty, d->tz, d->tg_mem_bytes);
  }
  fputc(']', t->fp);
  if (cb->dispatch_count > rec_n) {
    fputs(",\"dispatches_truncated\":true", t->fp);
  }
  fprintf(t->fp,
          ",\"status\":\"%s\",\"timing_source\":\"%s\",\"gpu_dur_us\":%.3f,\"host_dur_us\":%.3f",
          status_str, timing_src, gpu_dur, host_dur);
  if (cb->kernel_start_ns > 0 && cb->kernel_end_ns >= cb->kernel_start_ns) {
    fprintf(t->fp, ",\"kernel_dur_us\":%.3f", dur_us(cb->kernel_start_ns, cb->kernel_end_ns));
  }
  if (!cb->ok && cb->error_msg[0] != '\0') {
    fputs(",\"error\":", t->fp);
    write_json_str(t->fp, cb->error_msg);
  }
  fputs("}}", t->fp);

  /* 4. Flow finish event bound to enclosing GPU slice. */
  begin_event(t);
  fprintf(t->fp,
          "{\"ph\":\"f\",\"bp\":\"e\",\"cat\":\"gpu.flow\",\"name\":\"submit\",\"id\":%" PRIu64
          ",\"pid\":1,\"tid\":%" PRIu64 ",\"ts\":%.3f}",
          flow_id, cb->queue_id, gpu_ts);

  maybe_flush(t);
}

void kmtl_tracer_close(kmtl_tracer_t *t) {
  if (!t) return;
  if (!t->closed && t->fp) {
    t->closed = true;
    fputs("\n]}\n", t->fp);
    fflush(t->fp);
    fclose(t->fp);
    t->fp = NULL;
  }
  free(t->known_queues);
  t->known_queues = NULL;
  free(t);
}
