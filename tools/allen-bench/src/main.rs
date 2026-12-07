#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Reproducible `--release` and `--profile profiling` benchmark harness for Allen.
//!
//! Scenarios can be run together (`--scenario all`) or individually so flamegraph
//! profilers (`samply`, `xctrace`, `perf`) isolate one hot path at a time.

use allen_model::provider::{
    CompletionRequest, CompletionResponse, CredentialProvider, Message, ModelProvider,
    ProviderPolicy, Role, ScriptedProvider, SecretString, StaticKeyProvider, StopReason,
    StreamEvent, WireProtocol,
};
use allen_model::transports::MultiProtocolHttpProvider;
use allen_policy::policy::{
    ActionDescriptor, Allowlist, EffectClass, ExecutionRole, PolicyCeiling, PolicyGate,
    StaticPolicyGate, ToolIdentity,
};
use allen_policy::policy_codec::SseMetadataAccumulator;
use allen_policy::spend::{BudgetLimits, BudgetSnapshot, SpendVerdict};
use allen_runtime::profiling::{
    ProfilingConfig, frame_mark, init_profiling, is_tracy_connected, wait_for_tracy_connection,
};
use allen_runtime::{
    EventSink, PromptPrefix, RuntimeEvent, RuntimeOptions, SessionRuntime, StaticToolRegistry,
    TurnStopReason,
};
use allen_store::{
    CommandStore, InMemoryStore, LeaseStore, NewSpendEntry, OwnerId, PendingCommandReceipt,
    SessionStore, StepCommit,
};
use allen_store_sqlite::{JournalMode, SqliteAgentStore, SqliteStoreConfig};
use allen_types::http::HttpUrl;
use allen_types::ids::{CommandId, EntryId, SessionId, SessionRevision, TenantId};
use allen_types::journal::{EffectEvent, EffectState, transition_effect};
use allen_types::lifecycle::CommandSettlement;
use allen_types::money::{
    BasisPoints, BillingClass, CostBasis, MicroUsd, SpendCategory, TokenUsage,
};
use allen_types::session::{
    ContentBlock, InputBehavior, SessionCommand, SessionCommandBody, SessionEntry,
    SessionEntryPayload, ThinkingLevel,
};
use futures_util::StreamExt;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};

#[cfg(not(any(target_env = "msvc", target_arch = "wasm32")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const DEFAULT_ITERATIONS: usize = 2_000;
const DEFAULT_WARMUP: usize = 200;
const RSS_TRIALS: usize = 3;
const COLD_START_TRIALS: usize = 5;
const CLI_SETTLE_DELAY: Duration = Duration::from_millis(500);
const CLI_READY_TIMEOUT: Duration = Duration::from_secs(15);

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    All,
    Policy,
    Sse,
    TurnLoop,
    SqliteCommit,
    ColdStart,
    Rss,
}

impl Scenario {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "all" => Ok(Self::All),
            "policy" => Ok(Self::Policy),
            "sse" => Ok(Self::Sse),
            "turn-loop" => Ok(Self::TurnLoop),
            "sqlite-commit" => Ok(Self::SqliteCommit),
            "cold-start" => Ok(Self::ColdStart),
            "rss" => Ok(Self::Rss),
            _ => Err(format!(
                "unknown --scenario '{raw}' (expected all|policy|sse|turn-loop|sqlite-commit|cold-start|rss)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RssBackend {
    InMemory,
    SqliteWal,
}

impl RssBackend {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "in-memory" => Ok(Self::InMemory),
            "sqlite-wal" => Ok(Self::SqliteWal),
            _ => Err(format!("unknown rss worker backend '{raw}'")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::InMemory => "in-memory",
            Self::SqliteWal => "sqlite-wal",
        }
    }
}

#[derive(Debug)]
struct CliConfig {
    scenario: Scenario,
    iterations: usize,
    warmup: usize,
    rss_sessions: Option<usize>,
    compare_clis: bool,
    json: bool,
    rss_worker: Option<(RssBackend, usize)>,
    cold_start_worker: bool,
    tracy_wait_ms: u64,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            scenario: Scenario::All,
            iterations: DEFAULT_ITERATIONS,
            warmup: DEFAULT_WARMUP,
            rss_sessions: None,
            compare_clis: false,
            json: false,
            rss_worker: None,
            cold_start_worker: false,
            tracy_wait_ms: 0,
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage: allen-bench [OPTIONS]\n\
         \n\
         Options:\n\
           --scenario <all|policy|sse|turn-loop|sqlite-commit|cold-start|rss>  Scenario to run (default: all)\n\
           --iterations <N>                                                    Measured iterations (default: 2000)\n\
           --warmup <N>                                                        Warmup iterations (default: 200)\n\
           --rss-sessions <N>                                                  Run in-process RSS test with N sessions\n\
           --compare-clis                                                      Compare Allen against pi and omp on PATH\n\
           --tracy-wait-ms <MS>                                                Wait up to MS ms before start for Tracy attach and flush up to 500ms on exit (default: 0)\n\
           --json                                                              Emit machine-readable JSON\n\
           -h, --help                                                          Show this help"
    );
}

fn parse_args<I>(args: I) -> Result<Option<CliConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = CliConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--json" => cfg.json = true,
            "--compare-clis" => cfg.compare_clis = true,
            "--cold-start-worker" => cfg.cold_start_worker = true,
            "--scenario" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--scenario requires a value".to_owned())?;
                cfg.scenario = Scenario::parse(&val)?;
            }
            "--iterations" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--iterations requires a value".to_owned())?;
                let n: usize = val
                    .parse()
                    .map_err(|e| format!("invalid --iterations '{val}': {e}"))?;
                if n == 0 {
                    return Err("--iterations must be >= 1".to_owned());
                }
                cfg.iterations = n;
            }
            "--warmup" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--warmup requires a value".to_owned())?;
                cfg.warmup = val
                    .parse()
                    .map_err(|e| format!("invalid --warmup '{val}': {e}"))?;
            }
            "--rss-sessions" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--rss-sessions requires a value".to_owned())?;
                cfg.rss_sessions = Some(
                    val.parse()
                        .map_err(|e| format!("invalid --rss-sessions '{val}': {e}"))?,
                );
            }
            "--rss-worker" => {
                let kind = iter
                    .next()
                    .ok_or_else(|| "--rss-worker requires <backend> <count>".to_owned())?;
                let count_raw = iter
                    .next()
                    .ok_or_else(|| "--rss-worker requires <backend> <count>".to_owned())?;
                let backend = RssBackend::parse(&kind)?;
                let count: usize = count_raw
                    .parse()
                    .map_err(|e| format!("invalid --rss-worker count '{count_raw}': {e}"))?;
                cfg.rss_worker = Some((backend, count));
            }
            "--tracy-wait-ms" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--tracy-wait-ms requires a value".to_owned())?;
                cfg.tracy_wait_ms = val
                    .parse()
                    .map_err(|e| format!("invalid --tracy-wait-ms '{val}': {e}"))?;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(Some(cfg))
}

#[derive(Clone, Debug, Serialize)]
struct HostMetadata {
    cpu: String,
    os: String,
    os_version: String,
    arch: String,
    rustc_version: String,
    profile: String,
    binary_bytes: Option<u64>,
    stripped_binary_bytes: Option<u64>,
    allen_types_wasm32_rlib_bytes: Option<u64>,
    allen_policy_wasm32_rlib_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct LatencyStats {
    name: String,
    description: String,
    iterations: usize,
    warmup: usize,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p99_9_us: f64,
    mean_us: f64,
    min_us: f64,
    max_us: f64,
    ops_per_sec: f64,
}

#[derive(Clone, Debug, Serialize)]
struct ColdStartStats {
    name: String,
    command: String,
    trials: usize,
    median_ms: f64,
    min_ms: f64,
    max_ms: f64,
    trials_ms: Vec<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rss_main_kib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rss_tree_kib: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rss_trials_kib: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct RssPoint {
    label: String,
    category: String,
    sessions: usize,
    rss_kib: u64,
    rss_mib: f64,
    trials_kib: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rss_main_kib: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct RssReport {
    baseline_kib: u64,
    per_session_kib_at_1000: f64,
    points: Vec<RssPoint>,
}

#[derive(Clone, Debug, Serialize)]
struct BenchmarkReport {
    host: HostMetadata,
    latency: Vec<LatencyStats>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cold_start: Vec<ColdStartStats>,
    rss: Option<RssReport>,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("allen-bench-{prefix}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create temp dir {}: {e}", dir.display()))?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_command_trim(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

fn find_wasm_rlib_size(crate_prefix: &str) -> Option<u64> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent()?.parent()?;
    let candidates = [
        repo_root
            .join("target/wasm32-unknown-unknown/release")
            .join(format!("{crate_prefix}.rlib")),
        repo_root.join("target/wasm32-unknown-unknown/release/deps"),
    ];
    if let Ok(meta) = fs::metadata(&candidates[0]) {
        return Some(meta.len());
    }
    let deps_dir = &candidates[1];
    let entries = fs::read_dir(deps_dir).ok()?;
    let mut best: Option<(std::time::SystemTime, u64)> = None;
    let prefix = format!("{crate_prefix}-");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(&prefix)
            && name_str.ends_with(".rlib")
            && let Ok(meta) = entry.metadata()
        {
            let mtime = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if best.is_none_or(|(prev_t, _)| mtime > prev_t) {
                best = Some((mtime, meta.len()));
            }
        }
    }
    best.map(|(_, len)| len)
}

fn collect_host_metadata() -> HostMetadata {
    let cpu = run_command_trim("sysctl", ["-n", "machdep.cpu.brand_string"].as_slice())
        .or_else(|| {
            fs::read_to_string("/proc/cpuinfo").ok().and_then(|txt| {
                txt.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_owned())
            })
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let os_version = run_command_trim("sw_vers", ["-productVersion"].as_slice())
        .or_else(|| run_command_trim("uname", ["-r"].as_slice()))
        .unwrap_or_else(|| "unknown".to_owned());

    let rustc_version = env!("ALLEN_BENCH_RUSTC_VERSION").to_owned();

    let exe_path = std::env::current_exe().ok();
    let binary_bytes = exe_path
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| m.len());
    let stripped_binary_bytes = exe_path.as_ref().and_then(|src| {
        let guard = TempDirGuard::new("strip").ok()?;
        let dst = guard.path().join("allen-bench-stripped");
        fs::copy(src, &dst).ok()?;
        let ok = Command::new("strip")
            .arg(&dst)
            .status()
            .ok()
            .is_some_and(|s| s.success());
        if !ok {
            return None;
        }
        fs::metadata(&dst).ok().map(|m| m.len())
    });

    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release-opt3"
    };

    HostMetadata {
        cpu,
        os: std::env::consts::OS.to_owned(),
        os_version,
        arch: std::env::consts::ARCH.to_owned(),
        rustc_version,
        profile: profile.to_owned(),
        binary_bytes,
        stripped_binary_bytes,
        allen_types_wasm32_rlib_bytes: find_wasm_rlib_size("liballen_types"),
        allen_policy_wasm32_rlib_bytes: find_wasm_rlib_size("liballen_policy"),
    }
}

fn percentile_sorted(sorted_ns: &[u128], p: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    if sorted_ns.len() == 1 {
        return sorted_ns[0] as f64 / 1_000.0;
    }
    let rank = p * (sorted_ns.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - lo as f64;
    let lo_v = sorted_ns[lo] as f64;
    let hi_v = sorted_ns[hi] as f64;
    (lo_v + (hi_v - lo_v) * frac) / 1_000.0
}

fn compute_latency_stats(
    name: &str,
    description: &str,
    warmup: usize,
    mut samples_ns: Vec<u128>,
) -> LatencyStats {
    let iterations = samples_ns.len();
    samples_ns.sort_unstable();
    let total_ns: u128 = samples_ns.iter().copied().sum();
    let mean_ns = if iterations > 0 {
        total_ns as f64 / iterations as f64
    } else {
        0.0
    };
    let mean_us = mean_ns / 1_000.0;
    let ops_per_sec = if mean_ns > 0.0 {
        1_000_000_000.0 / mean_ns
    } else {
        0.0
    };
    let min_us = samples_ns.first().copied().unwrap_or(0) as f64 / 1_000.0;
    let max_us = samples_ns.last().copied().unwrap_or(0) as f64 / 1_000.0;

    LatencyStats {
        name: name.to_owned(),
        description: description.to_owned(),
        iterations,
        warmup,
        p50_us: percentile_sorted(&samples_ns, 0.50),
        p95_us: percentile_sorted(&samples_ns, 0.95),
        p99_us: percentile_sorted(&samples_ns, 0.99),
        p99_9_us: percentile_sorted(&samples_ns, 0.999),
        mean_us,
        min_us,
        max_us,
        ops_per_sec,
    }
}

#[inline(never)]
fn bench_policy_gate(iterations: usize, warmup: usize) -> Result<LatencyStats, String> {
    let ceiling = PolicyCeiling::try_new(
        ExecutionRole::Auditor,
        vec![EffectClass::ReadFs],
        Allowlist::Only(vec!["read".to_owned()]),
        Allowlist::Only(vec!["/workspace".to_owned()]),
        Allowlist::deny_all(),
        Some(MicroUsd::try_from_micros(5_000_000).map_err(|e| e.to_string())?),
        0,
    )
    .map_err(|e| e.to_string())?;
    let gate = StaticPolicyGate::new(ceiling, 1);
    let tool = ToolIdentity {
        name: "read".to_owned(),
        implementation_id: "allen-bench::read".to_owned(),
        schema_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_owned(),
    };
    let action = ActionDescriptor::new(
        tool,
        EffectClass::ReadFs,
        vec!["/workspace/crates/allen-policy/src/policy.rs".to_owned()],
        &serde_json::json!({"path": "/workspace/crates/allen-policy/src/policy.rs"}),
    );
    let limits = BudgetLimits {
        hard_cost_cap: Some(MicroUsd::try_from_micros(5_000_000).map_err(|e| e.to_string())?),
        hard_token_cap: Some(500_000),
        soft_stop_bps: BasisPoints::DEFAULT_SOFT_STOP,
        ..BudgetLimits::default()
    };
    let committed_cost = MicroUsd::try_from_micros(125_000).map_err(|e| e.to_string())?;
    let reserved = MicroUsd::try_from_micros(45_000).map_err(|e| e.to_string())?;
    let committed_tokens = 18_500_u64;

    let mut samples = Vec::with_capacity(iterations);
    let total = warmup + iterations;
    for idx in 0..total {
        let start = Instant::now();
        let permit = gate
            .authorize(black_box(&action))
            .map_err(|e| e.to_string())?;
        gate.verify_permit(black_box(&permit), black_box(&action))
            .map_err(|e| e.to_string())?;
        let snap = BudgetSnapshot::evaluate(
            black_box(committed_cost),
            black_box(reserved),
            black_box(committed_tokens),
            black_box(limits),
        );
        if snap.verdict != SpendVerdict::Allow {
            return Err(format!("unexpected spend verdict {:?}", snap.verdict));
        }
        let claimed = transition_effect(black_box(EffectState::Prepared), EffectEvent::Claim)
            .map_err(|e| e.to_string())?;
        let observed = transition_effect(black_box(claimed), EffectEvent::Observe)
            .map_err(|e| e.to_string())?;
        if observed != EffectState::Observed {
            return Err(format!("unexpected effect state {observed:?}"));
        }
        let _ = black_box((permit, snap, observed));
        let elapsed_ns = start.elapsed().as_nanos();
        if idx >= warmup {
            samples.push(elapsed_ns);
            frame_mark();
        }
    }

    Ok(compute_latency_stats(
        "layer0_policy_budget_effect",
        "StaticPolicyGate::authorize + verify_permit + BudgetSnapshot::evaluate + EffectMachine Claim->Observe",
        warmup,
        samples,
    ))
}

#[inline(never)]
fn bench_sse_pure_scan(iterations: usize, warmup: usize) -> Result<LatencyStats, String> {
    let chunks: [&[u8]; 4] = [
        b"data: {\"id\":\"cmpl_1\",\"provider\":\"Anthropic\",\"choices\":[{\"delta\":{\"content\":\"Checking \"}}]}\n\n",
        b"data: {\"id\":\"cmpl_1\",\"choices\":[{\"delta\":{\"content\":\"policy \"}}]}\n\n",
        b"data: {\"id\":\"cmpl_1\",\"provider\":\"Anthropic\",\"usage\":{\"prompt_tokens\":1420,\"completion_tokens\":38,\"prompt_tokens_details\":{\"cached_tokens\":1024},\"cost\":0.00185}}\n\n",
        b"data: [DONE]\n\n",
    ];
    let mut samples = Vec::with_capacity(iterations);
    let total = warmup + iterations;
    for idx in 0..total {
        let start = Instant::now();
        let mut acc = SseMetadataAccumulator::new();
        for chunk in chunks {
            let _ = black_box(acc.push_bytes(black_box(chunk)));
        }
        let _ = black_box(acc.finish());
        let meta = black_box(acc.metadata());
        if !acc.done_seen() || meta.usage.output_tokens != 38 {
            return Err("pure SSE metadata scan failed invariant".to_owned());
        }
        let elapsed_ns = start.elapsed().as_nanos();
        if idx >= warmup {
            samples.push(elapsed_ns);
        }
    }

    Ok(compute_latency_stats(
        "sse_chunk_scan_layer0",
        "allen_policy::policy_codec::SseMetadataAccumulator incremental split-chunk SSE metadata decode",
        warmup,
        samples,
    ))
}

const ANTHROPIC_SSE_CHUNKS: [&str; 6] = [
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":240,\"cache_read_input_tokens\":120}}}\n\n",
    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"All checks \"}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"passed.\"}}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n",
    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];

const OPENAI_RESPONSES_SSE_CHUNKS: [&str; 4] = [
    "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"All checks \"}\n\n",
    "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"passed.\"}\n\n",
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":240,\"input_tokens_details\":{\"cached_tokens\":120},\"output_tokens\":12}}}\n\n",
    "data: [DONE]\n\n",
];

async fn spawn_sse_loopback_server()
-> Result<(HttpUrl, watch::Sender<bool>, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind loopback SSE server failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 2048];
                let mut is_anthropic = true;
                while let Ok(n) = socket.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                        if let Some(first_line) = hdr.lines().next() {
                            is_anthropic = first_line.contains("/v1/messages");
                        }
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }

                let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if socket.write_all(head).await.is_err() {
                    return;
                }
                let chunks: &[&str] = if is_anthropic {
                    &ANTHROPIC_SSE_CHUNKS
                } else {
                    &OPENAI_RESPONSES_SSE_CHUNKS
                };
                for chunk in chunks {
                    let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                    if socket.write_all(frame.as_bytes()).await.is_err() {
                        return;
                    }
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
                let _ = socket.flush().await;
            });
        }
    });

    let url = HttpUrl::try_new(format!("http://{addr}")).map_err(|e| e.to_string())?;
    Ok((url, stop_tx, handle))
}

#[inline(never)]
async fn bench_sse_decode(iterations: usize, warmup: usize) -> Result<Vec<LatencyStats>, String> {
    let pure_stats = bench_sse_pure_scan(iterations, warmup)?;

    let (base_url, stop_tx, server_handle) = spawn_sse_loopback_server().await?;
    let creds: Arc<dyn CredentialProvider> = Arc::new(StaticKeyProvider::new(
        SecretString::try_new("bench-dummy-token").map_err(|e| e.to_string())?,
    ));
    let ant_provider =
        MultiProtocolHttpProvider::new("anthropic", base_url.clone(), Arc::clone(&creds));
    let oai_provider = MultiProtocolHttpProvider::new("openai", base_url, creds);

    let make_req = |protocol: WireProtocol, model_id: &str| CompletionRequest {
        request_id: "bench-sse".to_owned(),
        session_id: Some("sess-bench".to_owned()),
        model_id: model_id.to_owned(),
        protocol,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::text("Status")],
        }],
        tools: Vec::new(),
        max_output_tokens: NonZeroU32::new(256),
        temperature: None,
        thinking_level: ThinkingLevel::Off,
        response_format: None,
        policy: ProviderPolicy::default(),
    };

    let ant_req = make_req(WireProtocol::AnthropicMessages, "claude-sonnet-4-5");
    let oai_req = make_req(WireProtocol::OpenAiResponses, "gpt-5");

    let mut samples = Vec::with_capacity(iterations);
    let total = warmup + iterations;
    for idx in 0..total {
        let use_anthropic = idx % 2 == 0;
        let start = Instant::now();
        let mut stream = if use_anthropic {
            ant_provider.stream(black_box(ant_req.clone()))
        } else {
            oai_provider.stream(black_box(oai_req.clone()))
        };
        let mut done_resp = None;
        while let Some(ev) = stream.next().await {
            match ev {
                StreamEvent::Done(resp) => done_resp = Some(resp),
                StreamEvent::Error(err) => {
                    let _ = stop_tx.send(true);
                    server_handle.abort();
                    return Err(format!(
                        "SSE stream error on iter {idx}: {}",
                        err.safe_message
                    ));
                }
                other => {
                    let _ = black_box(other);
                }
            }
        }
        let resp = black_box(done_resp.ok_or_else(|| "missing StreamEvent::Done".to_owned())?);
        if resp.text() != "All checks passed." {
            return Err(format!("unexpected decoded SSE text: {}", resp.text()));
        }
        let elapsed_ns = start.elapsed().as_nanos();
        if idx >= warmup {
            samples.push(elapsed_ns);
            frame_mark();
        }
    }

    let _ = stop_tx.send(true);
    let _ = server_handle.await;

    let http_stats = compute_latency_stats(
        "sse_wire_decode_allen_model",
        "allen_model::MultiProtocolHttpProvider chunked SSE decode over loopback HTTP (AnthropicMessages / OpenAiResponses)",
        warmup,
        samples,
    );

    Ok(vec![http_stats, pure_stats])
}

fn make_bench_ceiling_and_tools() -> Result<(Arc<StaticPolicyGate>, Arc<StaticToolRegistry>), String>
{
    let ceiling = PolicyCeiling::try_new(
        ExecutionRole::Auditor,
        vec![EffectClass::ReadFs],
        Allowlist::deny_all(),
        Allowlist::Any,
        Allowlist::deny_all(),
        None,
        0,
    )
    .map_err(|e| e.to_string())?;
    let gate = Arc::new(StaticPolicyGate::new(ceiling, 1));
    let tools = Arc::new(StaticToolRegistry::try_new(Vec::new()).map_err(|e| e.to_string())?);
    Ok((gate, tools))
}

fn sample_completion_response() -> CompletionResponse {
    CompletionResponse {
        content: vec![ContentBlock::text("All checks passed.")],
        stop_reason: StopReason::Stop,
        usage: TokenUsage {
            input_tokens: 120,
            output_tokens: 16,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        },
        reported_cost: Some(MicroUsd::from_micros_clamped(420)),
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    }
}

#[inline(never)]
async fn bench_turn_loop_memory(iterations: usize, warmup: usize) -> Result<LatencyStats, String> {
    let tenant = TenantId::try_new("org:bench").map_err(|e| e.to_string())?;
    let owner = OwnerId::try_new("bench-worker").map_err(|e| e.to_string())?;
    let (gate, tools) = make_bench_ceiling_and_tools()?;
    let prompt = PromptPrefix::stable_only("You verify session invariants.");
    let options = RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages)
        .with_thinking(ThinkingLevel::Off);

    let mut samples = Vec::with_capacity(iterations);
    let total = warmup + iterations;
    for idx in 0..total {
        let store = Arc::new(InMemoryStore::new());
        let session = SessionId::try_new(format!("sess-turn-{idx}")).map_err(|e| e.to_string())?;
        store
            .create_session(&tenant, &session, None)
            .await
            .map_err(|e| e.to_string())?;
        let lease = store
            .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(60))
            .await
            .map_err(|e| e.to_string())?;
        let provider = Arc::new(ScriptedProvider::new());
        provider.push_response(sample_completion_response());

        let runtime = SessionRuntime::builder(store, provider, gate.clone(), tools.clone()).build();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let blocks = vec![ContentBlock::text("Verify status")];

        let start = Instant::now();
        let out = runtime
            .run_once(
                black_box(lease),
                black_box(prompt.clone()),
                black_box(blocks),
                black_box(options.clone()),
                cancel_rx,
            )
            .await
            .map_err(|e| e.to_string())?;
        let elapsed_ns = start.elapsed().as_nanos();
        let _ = black_box(&out);
        if out.stop_reason != TurnStopReason::Completed {
            return Err(format!("unexpected turn stop reason {:?}", out.stop_reason));
        }
        if idx >= warmup {
            samples.push(elapsed_ns);
            frame_mark();
        }
    }

    Ok(compute_latency_stats(
        "turn_loop_in_memory",
        "allen_runtime::SessionRuntime::run_once with InMemoryStore + ScriptedProvider",
        warmup,
        samples,
    ))
}

#[inline(never)]
async fn bench_sqlite_commit(
    iterations: usize,
    warmup: usize,
) -> Result<Vec<LatencyStats>, String> {
    let temp = TempDirGuard::new("sqlite-commit")?;
    let db_path = temp.path().join("allen-bench.sqlite");
    let cfg = SqliteStoreConfig::try_new(&db_path)
        .map_err(|e| e.to_string())?
        .with_journal_mode(JournalMode::Wal);
    let store = SqliteAgentStore::connect_and_migrate(cfg)
        .await
        .map_err(|e| e.to_string())?;

    let tenant = TenantId::try_new("org:bench").map_err(|e| e.to_string())?;
    let session = SessionId::try_new("sess-sqlite-1").map_err(|e| e.to_string())?;
    let owner = OwnerId::try_new("bench-worker").map_err(|e| e.to_string())?;
    store
        .create_session(&tenant, &session, None)
        .await
        .map_err(|e| e.to_string())?;
    let lease = store
        .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(300))
        .await
        .map_err(|e| e.to_string())?;

    let mut expected_revision = SessionRevision::INITIAL;
    let mut parent_entry_id: Option<EntryId> = None;
    let mut samples = Vec::with_capacity(iterations);
    let total = warmup + iterations;

    for idx in 0..total {
        let entry_id = EntryId::try_new(format!("entry-{idx}")).map_err(|e| e.to_string())?;
        let cmd_id = CommandId::try_new(format!("cmd-{idx}")).map_err(|e| e.to_string())?;
        let usage = TokenUsage {
            input_tokens: 180,
            output_tokens: 24,
            cache_read_tokens: 64,
            cache_write_tokens: 0,
        };
        let cost = MicroUsd::from_micros_clamped(640);
        let mut commit = StepCommit::empty(expected_revision);
        commit.bump_activity_epoch = true;
        commit.entries.push(SessionEntry {
            tenant_id: tenant.clone(),
            session_id: session.clone(),
            entry_id: entry_id.clone(),
            parent_entry_id: parent_entry_id.clone(),
            run_id: Some(lease.run_id().clone()),
            created_at_ms: 1_700_000_000_000 + idx as i64,
            payload: SessionEntryPayload::AssistantTurn {
                model_id: "claude-sonnet-4-5".to_owned(),
                provider: Some("anthropic".to_owned()),
                blocks: vec![ContentBlock::text("Committed step payload.")],
                stop_reason: "end_turn".to_owned(),
                usage,
                cost,
                cost_basis: CostBasis::ProviderReported,
            },
        });
        commit.spend.push(NewSpendEntry {
            billing_class: BillingClass::Billable,
            category: SpendCategory::Inference {
                provider: Some("anthropic".to_owned()),
                model_id: "claude-sonnet-4-5".to_owned(),
                usage,
            },
            cost,
            basis: CostBasis::ProviderReported,
            recorded_at_ms: 1_700_000_000_000 + idx as i64,
        });
        commit.receipt = Some(PendingCommandReceipt {
            command_id: cmd_id,
            settlement: CommandSettlement::Completed,
            payload_json: serde_json::json!({"ok": true, "step": idx}),
        });

        let start = Instant::now();
        let res = store
            .commit_step(black_box(&lease), black_box(commit))
            .await
            .map_err(|e| e.to_string())?;
        let elapsed_ns = start.elapsed().as_nanos();
        let _ = black_box(res);

        expected_revision = res.new_revision;
        parent_entry_id = Some(entry_id);
        if idx >= warmup {
            samples.push(elapsed_ns);
            frame_mark();
        }
    }

    // Raw OS fsync baseline in the same temp directory so storage hardware cost is explicit.
    let raw_path = temp.path().join("fsync-baseline.dat");
    let mut raw_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&raw_path)
        .map_err(|e| format!("open fsync baseline failed: {e}"))?;
    let payload = [0x5Au8; 512];
    let mut fsync_samples = Vec::with_capacity(iterations);
    for idx in 0..total {
        let start = Instant::now();
        raw_file
            .write_all(black_box(&payload))
            .map_err(|e| format!("write baseline failed: {e}"))?;
        raw_file
            .sync_data()
            .map_err(|e| format!("sync_data baseline failed: {e}"))?;
        let elapsed_ns = start.elapsed().as_nanos();
        if idx >= warmup {
            fsync_samples.push(elapsed_ns);
        }
    }

    Ok(vec![
        compute_latency_stats(
            "sqlite_step_commit_wal",
            "SqliteAgentStore::commit_step (WAL + PRAGMA synchronous=FULL + BEGIN IMMEDIATE + CAS + entry + spend + receipt)",
            warmup,
            samples,
        ),
        compute_latency_stats(
            "os_fsync_baseline",
            "512-byte file write_all + File::sync_data() in the same temp directory (APFS F_FULLFSYNC on macOS)",
            warmup,
            fsync_samples,
        ),
    ])
}

struct CompletionCountingSink {
    completed: AtomicUsize,
    notify: Notify,
}

impl CompletionCountingSink {
    fn new() -> Self {
        Self {
            completed: AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    async fn wait_for(&self, target: usize) {
        loop {
            if self.completed.load(Ordering::Acquire) >= target {
                return;
            }
            self.notify.notified().await;
        }
    }
}

impl EventSink for CompletionCountingSink {
    fn emit(&self, event: RuntimeEvent) {
        if matches!(event, RuntimeEvent::RunCompleted { .. }) {
            self.completed.fetch_add(1, Ordering::AcqRel);
            self.notify.notify_waiters();
        }
    }
}

async fn setup_actor_sessions<S>(
    store: Arc<S>,
    count: usize,
) -> Result<
    (
        Vec<mpsc::Sender<SessionCommand>>,
        Vec<watch::Sender<bool>>,
        Vec<tokio::task::JoinHandle<Result<(), allen_store::StoreError>>>,
    ),
    String,
>
where
    S: allen_store::AgentStore + 'static,
{
    let tenant = TenantId::try_new("org:bench").map_err(|e| e.to_string())?;
    let owner = OwnerId::try_new("bench-worker").map_err(|e| e.to_string())?;
    let (gate, tools) = make_bench_ceiling_and_tools()?;
    let sink = Arc::new(CompletionCountingSink::new());
    let prompt = PromptPrefix::stable_only("You verify session invariants.");
    let options = RuntimeOptions::new("claude-sonnet-4-5", WireProtocol::AnthropicMessages)
        .with_thinking(ThinkingLevel::Off);

    let provider = Arc::new(ScriptedProvider::new());
    for _ in 0..count {
        provider.push_response(sample_completion_response());
    }

    let runtime = Arc::new(
        SessionRuntime::builder(store.clone(), provider, gate, tools)
            .with_events(sink.clone())
            .build(),
    );

    let mut cmd_senders = Vec::with_capacity(count);
    let mut cancel_senders = Vec::with_capacity(count);
    let mut handles = Vec::with_capacity(count);

    for idx in 0..count {
        let session = SessionId::try_new(format!("rss-sess-{idx}")).map_err(|e| e.to_string())?;
        store
            .create_session(&tenant, &session, None)
            .await
            .map_err(|e| e.to_string())?;
        let lease = store
            .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(3600))
            .await
            .map_err(|e| e.to_string())?;
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let rt = Arc::clone(&runtime);
        let pr = prompt.clone();
        let opt = options.clone();
        let handle =
            tokio::spawn(async move { rt.serve_session(lease, pr, opt, cmd_rx, cancel_rx).await });

        let open_cmd = SessionCommand {
            command_id: CommandId::try_new(format!("open-{idx}")).map_err(|e| e.to_string())?,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::OpenAndConfigure {
                controls: Vec::new(),
            },
        };
        let submit_cmd = SessionCommand {
            command_id: CommandId::try_new(format!("sub-{idx}")).map_err(|e| e.to_string())?,
            expected_revision: None,
            origin: None,
            body: SessionCommandBody::Submit {
                behavior: InputBehavior::Start,
                blocks: vec![ContentBlock::text("Status check")],
            },
        };
        cmd_tx
            .send(open_cmd)
            .await
            .map_err(|_| "session command channel closed on open".to_owned())?;
        cmd_tx
            .send(submit_cmd)
            .await
            .map_err(|_| "session command channel closed on submit".to_owned())?;

        cmd_senders.push(cmd_tx);
        cancel_senders.push(cancel_tx);
        handles.push(handle);
    }

    if count > 0 {
        sink.wait_for(count).await;
    }

    Ok((cmd_senders, cancel_senders, handles))
}

fn parse_ps_tree_rss(ps_stdout: &str, root_pid: u32) -> Result<(u64, u64, Vec<u32>), String> {
    let mut rows: Vec<(u32, u32, u64)> = Vec::new();
    for line in ps_stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(ppid_s), Some(rss_s)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(rss)) = (
            pid_s.parse::<u32>(),
            ppid_s.parse::<u32>(),
            rss_s.parse::<u64>(),
        ) {
            rows.push((pid, ppid, rss));
        }
    }

    let main_rss = rows
        .iter()
        .find(|&&(pid, _, _)| pid == root_pid)
        .map(|&(_, _, rss)| rss)
        .ok_or_else(|| format!("ps output missing root pid {root_pid}"))?;

    let mut tree_pids = HashSet::from([root_pid]);
    loop {
        let mut added = false;
        for &(pid, ppid, _) in &rows {
            if tree_pids.contains(&ppid) && tree_pids.insert(pid) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    let tree_rss: u64 = rows
        .iter()
        .filter(|&&(pid, _, _)| tree_pids.contains(&pid))
        .map(|&(_, _, rss)| rss)
        .sum();
    let descendants: Vec<u32> = tree_pids
        .into_iter()
        .filter(|&pid| pid != root_pid)
        .collect();

    Ok((main_rss, tree_rss, descendants))
}

fn read_process_rss_kib(pid: u32) -> Result<u64, String> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .map_err(|e| format!("failed to run ps for pid {pid}: {e}"))?;
    if !out.status.success() {
        return Err(format!("ps failed for pid {pid}"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|e| format!("failed to parse ps rss '{}': {e}", text.trim()))
}

fn read_process_tree_rss_kib(root_pid: u32) -> Result<(u64, u64, Vec<u32>), String> {
    let out = Command::new("ps")
        .args(["-Ao", "pid=,ppid=,rss="])
        .output()
        .map_err(|e| format!("failed to run ps for process tree {root_pid}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ps failed while inspecting process tree {root_pid}"
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ps_tree_rss(&text, root_pid)
}

async fn run_cold_start_worker() -> Result<(), String> {
    let store = Arc::new(InMemoryStore::new());
    let (cmd_txs, _cancel_txs, handles) = setup_actor_sessions(store, 1).await?;

    let mut line = String::new();
    let bytes = std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("cold-start worker failed reading stdin: {e}"))?;
    if bytes > 0 {
        let req_id = serde_json::from_str::<serde_json::Value>(line.trim())
            .ok()
            .and_then(|v| v.get("id").and_then(|id| id.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "1".to_owned());
        let resp = serde_json::json!({
            "id": req_id,
            "type": "response",
            "command": "get_state",
            "success": true,
            "data": {
                "sessionId": "rss-sess-0",
                "backend": "in-memory"
            }
        });
        println!("{resp}");
        let _ = std::io::stdout().flush();
    }

    let mut eof_buf = String::new();
    while let Ok(n) = std::io::stdin().read_line(&mut eof_buf) {
        if n == 0 {
            break;
        }
        eof_buf.clear();
    }

    drop(cmd_txs);
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

async fn run_rss_worker(backend: RssBackend, count: usize) -> Result<(), String> {
    let _temp_guard: Option<TempDirGuard>;
    let (_cmd_txs, _cancel_txs, handles) = match backend {
        RssBackend::InMemory => {
            _temp_guard = None;
            let store = Arc::new(InMemoryStore::new());
            setup_actor_sessions(store, count).await?
        }
        RssBackend::SqliteWal => {
            let guard = TempDirGuard::new("rss-sqlite")?;
            let db_path = guard.path().join("rss-actors.sqlite");
            let cfg = SqliteStoreConfig::try_new(&db_path)
                .map_err(|e| e.to_string())?
                .with_journal_mode(JournalMode::Wal);
            let store = Arc::new(
                SqliteAgentStore::connect_and_migrate(cfg)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            _temp_guard = Some(guard);
            setup_actor_sessions(store, count).await?
        }
    };

    tokio::time::sleep(Duration::from_millis(40)).await;
    println!("READY");
    let _ = std::io::stdout().flush();

    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    drop(_cmd_txs);
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

fn measure_ready_child_rss(mut child: Child, name: &str) -> Result<u64, String> {
    let pid = child.id();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{name}: missing stdout pipe"))?;
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    let bytes = reader
        .read_line(&mut ready_line)
        .map_err(|e| format!("{name}: failed reading READY line: {e}"))?;
    if bytes == 0 || !ready_line.trim().starts_with("READY") {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "{name}: unexpected worker handshake '{ready_line}'"
        ));
    }

    std::thread::sleep(Duration::from_millis(50));
    let rss_kib = read_process_rss_kib(pid)?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"DONE\n");
        let _ = stdin.flush();
    }
    let _ = child.wait();
    Ok(rss_kib)
}

fn median_u64(mut vals: Vec<u64>) -> u64 {
    vals.sort_unstable();
    vals[vals.len() / 2]
}

fn measure_allen_rss_trials(
    exe: &Path,
    backend: RssBackend,
    count: usize,
    trials: usize,
) -> Result<(u64, Vec<u64>), String> {
    let mut runs = Vec::with_capacity(trials);
    for _ in 0..trials {
        let child = Command::new(exe)
            .args(["--rss-worker", backend.as_str(), &count.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("failed spawning rss worker: {e}"))?;
        let rss = measure_ready_child_rss(child, "allen-rss-worker")?;
        runs.push(rss);
    }
    Ok((median_u64(runs.clone()), runs))
}

fn measure_interpreter_floor(bin: &str, args: &[&str], trials: usize) -> Option<(u64, Vec<u64>)> {
    let mut runs = Vec::with_capacity(trials);
    for _ in 0..trials {
        let child = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let rss = measure_ready_child_rss(child, bin).ok()?;
        runs.push(rss);
    }
    Some((median_u64(runs.clone()), runs))
}

fn median_f64(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(f64::total_cmp);
    vals[vals.len() / 2]
}

fn find_executable_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if !candidate.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(&candidate)
                && meta.permissions().mode() & 0o111 != 0
            {
                return Some(candidate);
            }
        }
        #[cfg(not(unix))]
        {
            return Some(candidate);
        }
    }
    None
}

fn run_help_check(bin: &Path, needles: &[&str]) -> bool {
    let Ok(out) = Command::new(bin).arg("--help").output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    needles.iter().all(|n| combined.contains(n))
}

fn run_version_trim(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcTargetKind {
    AllenWorker,
    Pi,
    Omp,
}

#[derive(Clone, Debug)]
struct RpcCliTarget {
    kind: RpcTargetKind,
    label: String,
    rss_label: String,
    command_desc: String,
    bin: PathBuf,
}

fn detect_external_clis() -> Vec<RpcCliTarget> {
    let mut targets = Vec::new();
    if let Some(pi_bin) = find_executable_in_path("pi")
        && run_help_check(&pi_bin, &["--mode", "--no-session", "--no-tools"])
    {
        let ver = run_version_trim(&pi_bin).unwrap_or_else(|| "unknown".to_owned());
        targets.push(RpcCliTarget {
            kind: RpcTargetKind::Pi,
            label: format!("Pi {ver} (headless RPC)"),
            rss_label: format!("Pi {ver} (1 headless RPC session)"),
            command_desc: "pi --mode rpc --no-session --no-tools --offline".to_owned(),
            bin: pi_bin,
        });
    }

    if let Some(omp_bin) = find_executable_in_path("omp")
        && run_help_check(&omp_bin, &["--mode", "--no-session", "--no-tools"])
    {
        let raw_ver = run_version_trim(&omp_bin).unwrap_or_else(|| "unknown".to_owned());
        let ver = raw_ver
            .strip_prefix("omp/")
            .unwrap_or(&raw_ver)
            .trim()
            .to_owned();
        targets.push(RpcCliTarget {
            kind: RpcTargetKind::Omp,
            label: format!("Oh My Pi {ver} (headless RPC)"),
            rss_label: format!("Oh My Pi {ver} (1 headless RPC session)"),
            command_desc: "omp --mode rpc --no-session --no-tools --offline --model anthropic/claude-sonnet-4-5".to_owned(),
            bin: omp_bin,
        });
    }

    targets
}

fn is_get_state_success(line: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
        return false;
    };
    val.get("type").and_then(|v| v.as_str()) == Some("response")
        && val.get("command").and_then(|v| v.as_str()) == Some("get_state")
        && val.get("id").and_then(|v| v.as_str()) == Some("1")
        && val.get("success").and_then(|v| v.as_bool()) == Some(true)
}

fn kill_child_and_descendants(pid: u32, child: &mut Child) {
    if let Ok((_, _, descendants)) = read_process_tree_rss_kib(pid) {
        for desc_pid in &descendants {
            let _ = Command::new("kill")
                .args(["-TERM", &desc_pid.to_string()])
                .status();
        }
    }
    let _ = child.kill();
    if let Ok((_, _, descendants)) = read_process_tree_rss_kib(pid) {
        for desc_pid in &descendants {
            let _ = Command::new("kill")
                .args(["-KILL", &desc_pid.to_string()])
                .status();
        }
    }
    let _ = child.wait();
}

fn run_single_rpc_trial(target: &RpcCliTarget) -> Result<(f64, u64, u64), String> {
    let temp_guard = if matches!(target.kind, RpcTargetKind::AllenWorker) {
        None
    } else {
        Some(TempDirGuard::new("cli-compare")?)
    };

    let mut cmd = Command::new(&target.bin);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(ref guard) = temp_guard {
        let home_dir = guard.path().join("home");
        let sess_dir = guard.path().join("sessions");
        fs::create_dir_all(&home_dir).map_err(|e| format!("failed creating isolated HOME: {e}"))?;
        fs::create_dir_all(&sess_dir)
            .map_err(|e| format!("failed creating isolated session dir: {e}"))?;

        cmd.env_clear()
            .env("HOME", &home_dir)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TERM", "dumb")
            .env("PI_OFFLINE", "1")
            .env("PI_SKIP_VERSION_CHECK", "1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("http_proxy", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env("PI_PROXY", "http://127.0.0.1:1")
            .current_dir(&home_dir);

        match target.kind {
            RpcTargetKind::AllenWorker => {}
            RpcTargetKind::Pi => {
                cmd.args(["--mode", "rpc", "--no-session", "--no-tools", "--offline"]);
                cmd.arg("--session-dir").arg(&sess_dir);
            }
            RpcTargetKind::Omp => {
                cmd.args([
                    "--mode",
                    "rpc",
                    "--no-session",
                    "--no-tools",
                    "--offline",
                    "--model",
                    "anthropic/claude-sonnet-4-5",
                ]);
                cmd.arg("--session-dir").arg(&sess_dir);
            }
        }
    } else {
        cmd.arg("--cold-start-worker");
    }

    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{}: failed spawning child: {e}", target.label))?;
    let pid = child.id();

    let mut stdin_opt = child.stdin.take();
    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            kill_child_and_descendants(pid, &mut child);
            return Err(format!("{}: missing stdout pipe", target.label));
        }
    };
    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => {
            kill_child_and_descendants(pid, &mut child);
            return Err(format!("{}: missing stderr pipe", target.label));
        }
    };

    let (tx, rx) = std_mpsc::channel::<Result<(Instant, String), String>>();
    let stdout_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(Ok((Instant::now(), line))).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });

    let stderr_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut buf = String::new();
        let _ = std::io::Read::read_to_string(&mut reader, &mut buf);
        buf
    });

    if let Some(ref mut stdin) = stdin_opt
        && let Err(e) = stdin
            .write_all(b"{\"id\":\"1\",\"type\":\"get_state\"}\n")
            .and_then(|()| stdin.flush())
    {
        drop(stdin_opt);
        kill_child_and_descendants(pid, &mut child);
        let _ = stdout_thread.join();
        let stderr_txt = stderr_thread.join().unwrap_or_default();
        return Err(format!(
            "{}: failed writing RPC get_state: {e} ({})",
            target.label,
            stderr_txt.trim()
        ));
    }

    let deadline = start + CLI_READY_TIMEOUT;
    let mut ready_at: Option<Instant> = None;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match rx.recv_timeout(deadline.saturating_duration_since(now)) {
            Ok(Ok((ts, line))) => {
                if is_get_state_success(&line) {
                    ready_at = Some(ts);
                    break;
                }
            }
            Ok(Err(e)) => {
                drop(stdin_opt);
                kill_child_and_descendants(pid, &mut child);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(format!("{}: stdout read error: {e}", target.label));
            }
            Err(_) => break,
        }
    }

    let Some(ready_ts) = ready_at else {
        drop(stdin_opt);
        kill_child_and_descendants(pid, &mut child);
        let _ = stdout_thread.join();
        let stderr_txt = stderr_thread.join().unwrap_or_default();
        return Err(format!(
            "{}: timed out waiting for get_state response ({})",
            target.label,
            stderr_txt.trim()
        ));
    };

    let cold_ms = ready_ts.duration_since(start).as_secs_f64() * 1_000.0;
    std::thread::sleep(CLI_SETTLE_DELAY);
    let rss_res = read_process_tree_rss_kib(pid);

    drop(stdin_opt);
    kill_child_and_descendants(pid, &mut child);
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();

    let (main_kib, tree_kib, _) = rss_res?;
    Ok((cold_ms, main_kib, tree_kib))
}

fn measure_rpc_target(
    target: &RpcCliTarget,
    trials: usize,
) -> Result<(ColdStartStats, Vec<u64>, u64), String> {
    let mut ms_trials = Vec::with_capacity(trials);
    let mut main_kib_trials = Vec::with_capacity(trials);
    let mut tree_kib_trials = Vec::with_capacity(trials);

    for _ in 0..trials {
        let (ms, main_kib, tree_kib) = run_single_rpc_trial(target)?;
        ms_trials.push(ms);
        main_kib_trials.push(main_kib);
        tree_kib_trials.push(tree_kib);
    }

    let min_ms = ms_trials.iter().copied().fold(f64::INFINITY, f64::min);
    let max_ms = ms_trials.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let median_ms = median_f64(ms_trials.clone());
    let main_med = median_u64(main_kib_trials);
    let tree_med = median_u64(tree_kib_trials.clone());

    let stats = ColdStartStats {
        name: target.label.clone(),
        command: target.command_desc.clone(),
        trials,
        median_ms,
        min_ms,
        max_ms,
        trials_ms: ms_trials,
        rss_main_kib: Some(main_med),
        rss_tree_kib: Some(tree_med),
        rss_trials_kib: tree_kib_trials.clone(),
    };
    Ok((stats, tree_kib_trials, main_med))
}

fn bench_cold_start_and_clis(
    compare_clis: bool,
) -> Result<(Vec<ColdStartStats>, Vec<RssPoint>), String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("failed locating current executable: {e}"))?;
    let mut targets = vec![RpcCliTarget {
        kind: RpcTargetKind::AllenWorker,
        label: "Allen 1 session (InMemory child)".to_owned(),
        rss_label: "Allen 1 session (InMemory child, 500ms settle)".to_owned(),
        command_desc: "allen-bench --cold-start-worker".to_owned(),
        bin: exe,
    }];

    if compare_clis {
        targets.extend(detect_external_clis());
    }

    let mut cold_stats = Vec::with_capacity(targets.len());
    let mut cli_rss_points = Vec::new();

    for target in &targets {
        let (stats, tree_trials_kib, main_med) = measure_rpc_target(target, COLD_START_TRIALS)?;
        if !matches!(target.kind, RpcTargetKind::AllenWorker)
            && let Some(tree_kib) = stats.rss_tree_kib
        {
            cli_rss_points.push(RssPoint {
                label: target.rss_label.clone(),
                category: "agent_cli_rpc".to_owned(),
                sessions: 1,
                rss_kib: tree_kib,
                rss_mib: tree_kib as f64 / 1024.0,
                trials_kib: tree_trials_kib,
                rss_main_kib: Some(main_med),
            });
        }
        cold_stats.push(stats);
    }

    Ok((cold_stats, cli_rss_points))
}

#[inline(never)]
async fn bench_actor_rss(single_session_count: Option<usize>) -> Result<RssReport, String> {
    if let Some(count) = single_session_count {
        let baseline_store = Arc::new(InMemoryStore::new());
        let (_b_tx, _b_cancel, b_handles) = setup_actor_sessions(baseline_store, 0).await?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let baseline_kib = read_process_rss_kib(std::process::id())?;
        drop(_b_tx);
        for h in b_handles {
            let _ = h.await;
        }

        let store = Arc::new(InMemoryStore::new());
        let (cmd_txs, cancel_txs, handles) = setup_actor_sessions(store, count).await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let rss_kib = read_process_rss_kib(std::process::id())?;
        let _ = black_box((&cmd_txs, &cancel_txs));
        drop(cmd_txs);
        for h in handles {
            let _ = h.await;
        }

        let per_session = if count > 0 {
            rss_kib.saturating_sub(baseline_kib) as f64 / count as f64
        } else {
            0.0
        };
        return Ok(RssReport {
            baseline_kib,
            per_session_kib_at_1000: per_session,
            points: vec![
                RssPoint {
                    label: "Allen baseline (0 sessions)".to_owned(),
                    category: "allen_in_memory".to_owned(),
                    sessions: 0,
                    rss_kib: baseline_kib,
                    rss_mib: baseline_kib as f64 / 1024.0,
                    trials_kib: vec![baseline_kib],
                    rss_main_kib: None,
                },
                RssPoint {
                    label: format!("Allen {count} concurrent sessions (in-process)"),
                    category: "allen_in_memory".to_owned(),
                    sessions: count,
                    rss_kib,
                    rss_mib: rss_kib as f64 / 1024.0,
                    trials_kib: vec![rss_kib],
                    rss_main_kib: None,
                },
            ],
        });
    }

    let exe =
        std::env::current_exe().map_err(|e| format!("failed locating current executable: {e}"))?;
    let mut points = Vec::new();
    let mut baseline_kib = 0_u64;
    let mut rss_1000_kib = 0_u64;

    for count in [0_usize, 1, 10, 100, 1_000] {
        let (rss_kib, trials_kib) =
            measure_allen_rss_trials(&exe, RssBackend::InMemory, count, RSS_TRIALS)?;
        if count == 0 {
            baseline_kib = rss_kib;
        }
        if count == 1_000 {
            rss_1000_kib = rss_kib;
        }
        let label = if count == 0 {
            "Allen baseline (0 sessions)".to_owned()
        } else if count == 1 {
            "Allen 1 session (InMemory)".to_owned()
        } else {
            format!("Allen {count} sessions (InMemory)")
        };
        points.push(RssPoint {
            label,
            category: "allen_in_memory".to_owned(),
            sessions: count,
            rss_kib,
            rss_mib: rss_kib as f64 / 1024.0,
            trials_kib,
            rss_main_kib: None,
        });
    }

    let (sqlite_kib, sqlite_trials) =
        measure_allen_rss_trials(&exe, RssBackend::SqliteWal, 100, RSS_TRIALS)?;
    points.push(RssPoint {
        label: "Allen 100 sessions (SQLite WAL)".to_owned(),
        category: "allen_sqlite_wal".to_owned(),
        sessions: 100,
        rss_kib: sqlite_kib,
        rss_mib: sqlite_kib as f64 / 1024.0,
        trials_kib: sqlite_trials,
        rss_main_kib: None,
    });

    if let Some((py_kib, py_trials)) = measure_interpreter_floor(
        "python3",
        &[
            "-c",
            "import asyncio, sys; print('READY', flush=True); sys.stdin.readline()",
        ],
        RSS_TRIALS,
    ) {
        points.push(RssPoint {
            label: "Python 3.13 + asyncio (bare interpreter floor, 0 sessions)".to_owned(),
            category: "bare_interpreter_floor".to_owned(),
            sessions: 0,
            rss_kib: py_kib,
            rss_mib: py_kib as f64 / 1024.0,
            trials_kib: py_trials,
            rss_main_kib: None,
        });
    }

    if let Some((node_kib, node_trials)) = measure_interpreter_floor(
        "node",
        &[
            "-e",
            "process.stdout.write('READY\\n'); process.stdin.resume(); process.stdin.once('data', () => process.exit(0));",
        ],
        RSS_TRIALS,
    ) {
        points.push(RssPoint {
            label: "Node.js v24 (bare interpreter floor, 0 sessions)".to_owned(),
            category: "bare_interpreter_floor".to_owned(),
            sessions: 0,
            rss_kib: node_kib,
            rss_mib: node_kib as f64 / 1024.0,
            trials_kib: node_trials,
            rss_main_kib: None,
        });
    }

    let per_session_kib_at_1000 = rss_1000_kib.saturating_sub(baseline_kib) as f64 / 1_000.0;
    Ok(RssReport {
        baseline_kib,
        per_session_kib_at_1000,
        points,
    })
}

fn print_human_report(report: &BenchmarkReport) {
    println!("Allen Benchmark Report");
    println!(
        "Host: {} | OS: {} {} | Arch: {} | {}",
        report.host.cpu,
        report.host.os,
        report.host.os_version,
        report.host.arch,
        report.host.rustc_version
    );
    if let Some(bytes) = report.host.binary_bytes {
        let stripped = report
            .host
            .stripped_binary_bytes
            .map(|s| {
                format!(
                    " | stripped: {:.2} MiB ({s} B)",
                    s as f64 / (1024.0 * 1024.0)
                )
            })
            .unwrap_or_default();
        println!(
            "Release binary size: {:.2} MiB ({bytes} B){stripped}",
            bytes as f64 / (1024.0 * 1024.0)
        );
    }
    if let (Some(t), Some(p)) = (
        report.host.allen_types_wasm32_rlib_bytes,
        report.host.allen_policy_wasm32_rlib_bytes,
    ) {
        println!(
            "Layer 0 wasm32 rlib sizes: allen-types = {:.1} KiB ({t} B), allen-policy = {:.1} KiB ({p} B)",
            t as f64 / 1024.0,
            p as f64 / 1024.0
        );
    }

    if !report.latency.is_empty() {
        println!("\nLatency Benchmarks (microseconds):");
        println!(
            "{:<30} {:>10} {:>10} {:>10} {:>10} {:>10} {:>12}",
            "Scenario", "p50 (us)", "p95 (us)", "p99 (us)", "p99.9", "mean", "ops/sec"
        );
        println!("{}", "-".repeat(98));
        for row in &report.latency {
            println!(
                "{:<30} {:>10.2} {:>10.2} {:>10.2} {:>10.2} {:>10.2} {:>12.0}",
                row.name,
                row.p50_us,
                row.p95_us,
                row.p99_us,
                row.p99_9_us,
                row.mean_us,
                row.ops_per_sec
            );
        }
    }

    if !report.cold_start.is_empty() {
        println!("\nCold-Start to Ready Latency (milliseconds):");
        println!(
            "{:<38} {:>12} {:>10} {:>10} {:>12}",
            "Runtime", "Median (ms)", "Min (ms)", "Max (ms)", "RSS (MiB)"
        );
        println!("{}", "-".repeat(86));
        for row in &report.cold_start {
            let rss_col = row
                .rss_tree_kib
                .map(|kib| format!("{:.2}", kib as f64 / 1024.0))
                .unwrap_or_else(|| "-".to_owned());
            println!(
                "{:<38} {:>12.2} {:>10.2} {:>10.2} {:>12}",
                row.name, row.median_ms, row.min_ms, row.max_ms, rss_col
            );
        }
    }

    if let Some(ref rss) = report.rss {
        println!("\nActor Session Resident Memory (RSS):");
        println!(
            "Baseline RSS: {:.2} MiB ({} KiB) | Incremental slope (0 -> 1000): {:.2} KiB/session",
            rss.baseline_kib as f64 / 1024.0,
            rss.baseline_kib,
            rss.per_session_kib_at_1000
        );
        println!(
            "{:<58} {:>10} {:>10}",
            "Configuration", "RSS (MiB)", "RSS (KiB)"
        );
        println!("{}", "-".repeat(82));
        for p in &rss.points {
            println!("{:<58} {:>10.2} {:>10}", p.label, p.rss_mib, p.rss_kib);
        }
    }
}

async fn run_cli() -> Result<(), String> {
    let Some(cfg) = parse_args(std::env::args().skip(1))? else {
        return Ok(());
    };

    if cfg.cold_start_worker {
        return run_cold_start_worker().await;
    }

    if let Some((backend, count)) = cfg.rss_worker {
        return run_rss_worker(backend, count).await;
    }

    let mut tracy_attached = false;
    if cfg!(feature = "tracy") || std::env::var_os("RUST_LOG").is_some() {
        let enable_fmt = !cfg.json && std::env::var_os("RUST_LOG").is_some();
        let _ = init_profiling(
            ProfilingConfig::default()
                .with_default_filter("info")
                .with_fmt(enable_fmt)
                .with_tracy(cfg!(feature = "tracy")),
        );
        if cfg!(feature = "tracy") && cfg.tracy_wait_ms > 0 {
            tracy_attached =
                wait_for_tracy_connection(Duration::from_millis(cfg.tracy_wait_ms)).await;
        }
    }

    let host = collect_host_metadata();
    let mut latency = Vec::new();
    let mut cold_start = Vec::new();
    let mut rss = None;

    match cfg.scenario {
        Scenario::All => {
            latency.push(bench_policy_gate(cfg.iterations, cfg.warmup)?);
            latency.extend(bench_sse_decode(cfg.iterations, cfg.warmup).await?);
            latency.push(bench_turn_loop_memory(cfg.iterations, cfg.warmup).await?);
            latency.extend(bench_sqlite_commit(cfg.iterations, cfg.warmup).await?);
            let mut rss_report = bench_actor_rss(cfg.rss_sessions).await?;
            let (cs_stats, cli_rss_points) = bench_cold_start_and_clis(cfg.compare_clis)?;
            cold_start = cs_stats;
            rss_report.points.extend(cli_rss_points);
            rss = Some(rss_report);
        }
        Scenario::Policy => {
            latency.push(bench_policy_gate(cfg.iterations, cfg.warmup)?);
        }
        Scenario::Sse => {
            latency.extend(bench_sse_decode(cfg.iterations, cfg.warmup).await?);
        }
        Scenario::TurnLoop => {
            latency.push(bench_turn_loop_memory(cfg.iterations, cfg.warmup).await?);
        }
        Scenario::SqliteCommit => {
            latency.extend(bench_sqlite_commit(cfg.iterations, cfg.warmup).await?);
        }
        Scenario::ColdStart => {
            let (cs_stats, _) = bench_cold_start_and_clis(cfg.compare_clis)?;
            cold_start = cs_stats;
        }
        Scenario::Rss => {
            let mut rss_report = bench_actor_rss(cfg.rss_sessions).await?;
            if cfg.compare_clis {
                let (_, cli_rss_points) = bench_cold_start_and_clis(true)?;
                rss_report.points.extend(cli_rss_points);
            }
            rss = Some(rss_report);
        }
    }

    let report = BenchmarkReport {
        host,
        latency,
        cold_start,
        rss,
    };
    if cfg.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize benchmark JSON: {e}"))?;
        println!("{json}");
    } else {
        print_human_report(&report);
    }

    if (tracy_attached || is_tracy_connected()) && cfg.tracy_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(cfg.tracy_wait_ms.min(500))).await;
    }

    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(err) = run_cli().await {
        eprintln!("allen-bench error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_rejects_bad_inputs() {
        let cfg = parse_args([
            "--scenario".to_owned(),
            "policy".to_owned(),
            "--iterations".to_owned(),
            "500".to_owned(),
            "--warmup".to_owned(),
            "25".to_owned(),
            "--compare-clis".to_owned(),
            "--tracy-wait-ms".to_owned(),
            "250".to_owned(),
            "--json".to_owned(),
        ])
        .expect("valid flags")
        .expect("not help");
        assert_eq!(cfg.scenario, Scenario::Policy);
        assert_eq!(cfg.iterations, 500);
        assert_eq!(cfg.warmup, 25);
        assert!(cfg.compare_clis);
        assert_eq!(cfg.tracy_wait_ms, 250);
        assert!(cfg.json);

        let cs_cfg = parse_args(["--scenario".to_owned(), "cold-start".to_owned()])
            .expect("valid cold-start")
            .expect("not help");
        assert_eq!(cs_cfg.scenario, Scenario::ColdStart);

        assert!(parse_args(["--scenario".to_owned(), "bogus".to_owned()]).is_err());
        assert!(parse_args(["--iterations".to_owned(), "0".to_owned()]).is_err());
    }

    #[test]
    fn computes_percentiles_accurately() {
        let samples = vec![1_000, 2_000, 3_000, 4_000, 5_000];
        let stats = compute_latency_stats("test", "desc", 0, samples);
        assert!((stats.p50_us - 3.0).abs() < 1e-6);
        assert!((stats.min_us - 1.0).abs() < 1e-6);
        assert!((stats.max_us - 5.0).abs() < 1e-6);
        assert!((stats.mean_us - 3.0).abs() < 1e-6);
    }

    #[test]
    fn parses_process_tree_rss_and_get_state_responses() {
        let ps = "\
  100   1  10240\n\
  200 100 150000\n\
  201 200  24000\n\
  202 201   6000\n\
  300   1  99999\n";
        let (main_kib, tree_kib, descendants) =
            parse_ps_tree_rss(ps, 200).expect("process tree parsed");
        assert_eq!(main_kib, 150_000);
        assert_eq!(tree_kib, 180_000);
        assert_eq!(descendants.len(), 2);
        assert!(descendants.contains(&201));
        assert!(descendants.contains(&202));
        assert!(parse_ps_tree_rss(ps, 999).is_err());

        assert!(is_get_state_success(
            r#"{"id":"1","type":"response","command":"get_state","success":true,"data":{}}"#
        ));
        assert!(!is_get_state_success(
            r#"{"type":"ready","protocolVersion":1}"#
        ));
        assert!(!is_get_state_success(
            r#"{"id":"1","type":"response","command":"get_state","success":false}"#
        ));
    }

    #[tokio::test]
    async fn smoke_tests_all_benchmark_drivers() {
        let policy = bench_policy_gate(10, 2).expect("policy bench");
        assert_eq!(policy.iterations, 10);

        let sse = bench_sse_decode(6, 2).await.expect("sse bench");
        assert_eq!(sse.len(), 2);

        let turn = bench_turn_loop_memory(5, 1).await.expect("turn bench");
        assert_eq!(turn.iterations, 5);

        let sqlite = bench_sqlite_commit(5, 1).await.expect("sqlite bench");
        assert_eq!(sqlite.len(), 2);

        let rss = bench_actor_rss(Some(2)).await.expect("rss bench");
        assert_eq!(rss.points.len(), 2);
    }
}
