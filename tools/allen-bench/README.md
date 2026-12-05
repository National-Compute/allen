# allen-bench

Reproducible release and profiling benchmark harness for Allen (`allen-types`, `allen-policy`, `allen-store`, `allen-store-sqlite`, `allen-model`, and `allen-runtime`).

This crate is excluded from the published workspace (`exclude = ["tools/allen-bench"]` in the root `Cargo.toml`) so it adds zero benchmark dependencies to the ten published libraries while staying immediately runnable from source.

## Quick Start

Run the full release benchmark suite and print a human-readable summary:

```sh
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario all
```

Save a machine-readable JSON baseline:

```sh
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario all --json > baseline.json
```

Compare a candidate branch against a saved baseline using `jq` or Python:

```sh
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario all --json > candidate.json
python3 - <<'PY'
import json
base = {r["name"]: r for r in json.load(open("baseline.json"))["latency"]}
cand = {r["name"]: r for r in json.load(open("candidate.json"))["latency"]}
for name, b in base.items():
    c = cand[name]
    dp50 = (c["p50_us"] - b["p50_us"]) / b["p50_us"] * 100.0
    dp99 = (c["p99_us"] - b["p99_us"]) / b["p99_us"] * 100.0
    print(f"{name:32s} p50: {b['p50_us']:8.2f} -> {c['p50_us']:8.2f} us ({dp50:+.1f}%) | p99: {b['p99_us']:8.2f} -> {c['p99_us']:8.2f} us ({dp99:+.1f}%)")
PY
```

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--scenario <name>` | `all` | One of `all`, `policy`, `sse`, `turn-loop`, `sqlite-commit`, `cold-start`, `rss` |
| `--iterations <N>` | `2000` | Measured iterations after warmup |
| `--warmup <N>` | `200` | Unmeasured warmup iterations |
| `--rss-sessions <N>` | unset | Run an in-process RSS measurement for `N` concurrent `SessionRuntime` sessions instead of the full spawned sweep (`0`, `1`, `10`, `100`, `1000`, `sqlite-wal 100`, bare interpreter floors) |
| `--compare-clis` | off | Auto-detect `pi` and `omp` on `PATH` and compare isolated headless RPC cold-start latency and process-tree RSS against Allen (`--mode rpc --no-session --no-tools`, isolated temp `HOME`, zero API keys, cleanly skipping any absent CLI) |
| `--tracy-wait-ms <MS>` | `0` | Wait up to `MS` ms before start for `tracy-capture` to attach, and flush up to 500 ms before exit (when built with `--features tracy`) |
| `--json` | off | Emit structured JSON (`host`, `latency`, `cold_start`, `rss`) to stdout |

Compare Allen child-process cold start and resident memory directly against installed `pi` and `omp` CLIs:

```sh
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario cold-start --compare-clis
cargo run --manifest-path tools/allen-bench/Cargo.toml --release -- --scenario all --compare-clis --json > baseline.json
```

## Profiling with `--profile profiling`

`tools/allen-bench/Cargo.toml` defines `[profile.profiling]` (`inherits = "release"`, `debug = "line-tables-only"`, `strip = false`), and every scenario driver (`bench_policy_gate`, `bench_sse_decode`, `bench_turn_loop_memory`, `bench_sqlite_commit`, `bench_actor_rss`) is annotated with `#[inline(never)]` and `std::hint::black_box` barriers.

Build the profiling binary first:

```sh
cargo build --manifest-path tools/allen-bench/Cargo.toml --profile profiling
```

Isolate any hot path with `samply`, macOS `xctrace`, or Linux `perf`:

```sh
# Cross-platform sampling profiler (macOS & Linux)
samply record tools/allen-bench/target/profiling/allen-bench --scenario turn-loop --iterations 10000

# macOS Instruments Time Profiler (xctrace)
xcrun xctrace record --template "Time Profiler" --output turn-loop.trace --launch -- \
  tools/allen-bench/target/profiling/allen-bench --scenario sqlite-commit --iterations 5000

# Linux perf with DWARF call graphs
perf record -F 999 -g --call-graph dwarf -- \
  tools/allen-bench/target/profiling/allen-bench --scenario sse --iterations 10000
perf report --stdio

# Head-to-head cold start and resident memory comparison on a pre-built profiling binary
tools/allen-bench/target/profiling/allen-bench --scenario cold-start --compare-clis
```

### Live Zone Profiling with Tracy (`--features tracy`)

Build `allen-bench` (or `allen-http`'s `transport_bench` example) with `tracy` and capture spans + frame marks headlessly:

```sh
cargo build --manifest-path tools/allen-bench/Cargo.toml --profile profiling --features tracy

# Record headless Tracy capture and inspect top zones
tracy-capture -o bench.tracy -f -a 127.0.0.1 &
tools/allen-bench/target/profiling/allen-bench --scenario sse --iterations 200 --tracy-wait-ms 5000
wait
tracy-csvexport -e bench.tracy | head -n 40
```

Look at the HTTP/TLS transport example directly with Tracy enabled:

```sh
cargo run --example transport_bench -p allen-http --profile profiling --features tracy -- --local --iters 50 --tracy-wait-ms 500
```

Measure Layer 0 `wasm32-unknown-unknown` release footprint:

```sh
cargo build --locked --release --target wasm32-unknown-unknown -p allen-types -p allen-policy
```
