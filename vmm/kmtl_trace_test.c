/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_trace.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *read_entire_file(const char *path) {
  FILE *fp = fopen(path, "rb");
  assert(fp != NULL);
  assert(fseek(fp, 0, SEEK_END) == 0);
  long sz = ftell(fp);
  assert(sz > 0);
  rewind(fp);
  char *buf = malloc((size_t)sz + 1);
  assert(buf != NULL);
  assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
  buf[sz] = '\0';
  fclose(fp);
  return buf;
}

static void test_open_error_handling(void) {
  char err[128] = {0};
  kmtl_tracer_t *t = kmtl_tracer_open("/nonexistent/dir/kido-trace.json", "Test GPU", err, sizeof(err));
  assert(t == NULL);
  assert(err[0] != '\0');

  kmtl_tracer_t *t2 = kmtl_tracer_open("", "Test GPU", err, sizeof(err));
  assert(t2 == NULL);
  kmtl_tracer_close(NULL);
}

static void test_trace_events_escaping_and_fallback(void) {
  char path[] = "/tmp/kido_kmtl_trace_test_XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);
  close(fd);

  char err[128] = {0};
  kmtl_tracer_t *t = kmtl_tracer_open(path, "Apple \"M5\" \\Max\nGPU", err, sizeof(err));
  assert(t != NULL);

  kmtl_tracer_register_queue(t, 7);
  kmtl_tracer_register_queue(t, 7); /* duplicate must be idempotent */

  /* Compile span */
  kmtl_tracer_record_compile(t, "CREATE_LIBRARY_SOURCE", "compile_library_source", NULL,
                             1, 10, 0, 2048, 2,
                             1000000000ULL, 1005500000ULL, true, NULL);

  /* Single-dispatch CB with real hardware timestamps */
  kmtl_trace_cb_t cb1;
  memset(&cb1, 0, sizeof(cb1));
  cb1.cb_seq = 1;
  cb1.queue_id = 7;
  cb1.client_id = 1;
  cb1.host_submit_ns = 1010000000ULL;
  cb1.host_complete_ns = 1010500000ULL;
  cb1.gpu_start_ns = 1010100000ULL;
  cb1.gpu_end_ns = 1010350000ULL;
  cb1.kernel_start_ns = 1010020000ULL;
  cb1.kernel_end_ns = 1010080000ULL;
  cb1.dispatch_count = 1;
  cb1.recorded_dispatches = 1;
  snprintf(cb1.dispatches[0].kernel, sizeof(cb1.dispatches[0].kernel), "kernel_\"quote\"\\tab\t_f32");
  cb1.dispatches[0].mode = KMTL_DISPATCH_THREADGROUPS;
  cb1.dispatches[0].gx = 64;
  cb1.dispatches[0].gy = 1;
  cb1.dispatches[0].gz = 1;
  cb1.dispatches[0].tx = 32;
  cb1.dispatches[0].ty = 1;
  cb1.dispatches[0].tz = 1;
  cb1.dispatches[0].tg_mem_bytes = 4096;
  cb1.ok = true;
  kmtl_tracer_record_cb(t, &cb1);

  /* Multi-dispatch CB exceeding cap (70 dispatches) + host fallback (gpu timestamps zero) */
  kmtl_trace_cb_t cb2;
  memset(&cb2, 0, sizeof(cb2));
  cb2.cb_seq = 2;
  cb2.queue_id = 7;
  cb2.client_id = 1;
  cb2.host_submit_ns = 1020000000ULL;
  cb2.host_complete_ns = 1020250000ULL;
  cb2.gpu_start_ns = 0;
  cb2.gpu_end_ns = 0;
  cb2.dispatch_count = 70;
  cb2.blit_count = 2;
  cb2.recorded_dispatches = KMTL_TRACE_MAX_DISPATCHES;
  for (uint32_t i = 0; i < KMTL_TRACE_MAX_DISPATCHES; i++) {
    snprintf(cb2.dispatches[i].kernel, sizeof(cb2.dispatches[i].kernel), "k_multi_%u", i);
    cb2.dispatches[i].mode = (i == 0) ? KMTL_DISPATCH_THREADS : KMTL_DISPATCH_INDIRECT;
    cb2.dispatches[i].gx = 128;
    cb2.dispatches[i].gy = 1;
    cb2.dispatches[i].gz = 1;
    cb2.dispatches[i].tx = 16;
    cb2.dispatches[i].ty = 1;
    cb2.dispatches[i].tz = 1;
  }
  cb2.ok = false;
  snprintf(cb2.error_msg, sizeof(cb2.error_msg), "GPU fault\nline2");
  kmtl_tracer_record_cb(t, &cb2);

  /* Blit-only CB with inverted GPU timestamps (must fall back, never emit negative dur) */
  kmtl_trace_cb_t cb3;
  memset(&cb3, 0, sizeof(cb3));
  cb3.cb_seq = 3;
  cb3.queue_id = 9;
  cb3.client_id = 1;
  cb3.host_submit_ns = 1030000000ULL;
  cb3.host_complete_ns = 1030100000ULL;
  cb3.gpu_start_ns = 1030090000ULL;
  cb3.gpu_end_ns = 1030010000ULL; /* inverted */
  cb3.blit_count = 1;
  cb3.ok = true;
  kmtl_tracer_record_cb(t, &cb3);

  kmtl_tracer_close(t);

  char *json = read_entire_file(path);
  unlink(path);

  assert(strstr(json, "\"displayTimeUnit\":\"ms\"") != NULL);
  assert(strstr(json, "Apple \\\"M5\\\" \\\\Max\\nGPU") != NULL);
  assert(strstr(json, "GPU Execution (Apple \\\"M5\\\" \\\\Max\\nGPU)") != NULL);
  assert(strstr(json, "\"Host Metal Bridge\"") != NULL);
  assert(strstr(json, "\"cat\":\"gpu.compile\"") != NULL);
  assert(strstr(json, "\"name\":\"compile_library_source\"") != NULL);
  assert(strstr(json, "kernel_\\\"quote\\\"\\\\tab\\t_f32") != NULL);
  assert(strstr(json, "\"timing_source\":\"hardware\"") != NULL);
  assert(strstr(json, "\"timing_source\":\"host_fallback\"") != NULL);
  assert(strstr(json, "\"dur\":250.000") != NULL);
  assert(strstr(json, "\"name\":\"k_multi_0 (+69 dispatches)\"") != NULL);
  assert(strstr(json, "\"dispatches_truncated\":true") != NULL);
  assert(strstr(json, "\"error\":\"GPU fault\\nline2\"") != NULL);
  assert(strstr(json, "\"name\":\"blit\"") != NULL);
  assert(strstr(json, "\"ph\":\"s\",\"cat\":\"gpu.flow\"") != NULL);
  assert(strstr(json, "\"ph\":\"f\",\"bp\":\"e\",\"cat\":\"gpu.flow\"") != NULL);
  assert(strstr(json, "\"dur\":-") == NULL);
  assert(strstr(json, "\"ts\":-") == NULL);
  assert(strstr(json, "\n]}\n") != NULL);

  /* Queue 7 thread_name should only be emitted once per pid (2 total occurrences). */
  int q7_count = 0;
  for (const char *p = json; (p = strstr(p, "\"Queue 7\"")) != NULL; p += 9) {
    q7_count++;
  }
  assert(q7_count == 2);

  free(json);
}

int main(void) {
  test_open_error_handling();
  test_trace_events_escaping_and_fallback();
  assert(kmtl_trace_now_ns() > 0);
  printf("kmtl_trace_test: OK\n");
  return 0;
}
