# metal_pipeline_bench

Multi-command-buffer async pipelining and compute throughput benchmark using
standard unmodified Apple Metal APIs.

This benchmark produces the FP16 GEMM, SwiGLU, RMSNorm, and 3-deep pipelined
GPU utilization numbers reported in the Linux ARM64 hardware compatibility
matrix on `kido.sh`.

## Build and Run

Inside a KidoDarwin guest (`kido run --gpu ...`) with `clang` and the Darwin
SDK installed, or natively on Apple Silicon macOS for comparison:

```sh
make
./metal_pipeline_bench
```

To cross-compile from a macOS host for a KidoDarwin guest:

```sh
xcrun clang -arch arm64 -O2 -fobjc-arc -framework Foundation -framework Metal \
  -o metal_pipeline_bench metal_pipeline_bench.m
```
