//! Transport benchmark comparing `ColdHttp1`, `PooledHttp1`, and `PooledHttp2`
//! with post-quantum TLS (`aws-lc-rs` / `X25519MLKEM768`) telemetry.

#![forbid(unsafe_code)]

use allen_http::{
    RequestTimings, TransportMode, clear_http_connection_pool, open_http_stream_with_mode,
};
use allen_types::http::{HttpTimeouts, HttpUrl};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

const LIVE_ENDPOINTS: &[(&str, &str)] = &[
    ("anthropic", "https://api.anthropic.com/"),
    ("openai", "https://api.openai.com/v1/models"),
    ("gemini", "https://generativelanguage.googleapis.com/"),
    ("openrouter", "https://openrouter.ai/api/v1/models"),
    ("parallel", "https://api.parallel.ai/"),
    ("exa", "https://api.exa.ai/"),
];

struct Config {
    run_local: bool,
    run_live: bool,
    delay_ms: u64,
    iters: usize,
    concurrency: usize,
    tracy_wait_ms: u64,
}

#[derive(Clone)]
struct Sample {
    timings: RequestTimings,
    full_body: Duration,
}

fn parse_args() -> Result<Config, String> {
    let mut run_local = false;
    let mut run_live = false;
    let mut delay_ms = 15u64;
    let mut iters = 10usize;
    let mut concurrency = 8usize;
    let mut tracy_wait_ms = std::env::var("ALLEN_TRACY_WAIT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--local" => run_local = true,
            "--live" => run_live = true,
            "--delay-ms" => {
                let val = args.next().ok_or("missing value after --delay-ms")?;
                delay_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --delay-ms value: {val}"))?;
            }
            "--iters" => {
                let val = args.next().ok_or("missing value after --iters")?;
                iters = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iters value: {val}"))?;
            }
            "--concurrency" => {
                let val = args.next().ok_or("missing value after --concurrency")?;
                concurrency = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --concurrency value: {val}"))?;
            }
            "--tracy-wait-ms" => {
                let val = args.next().ok_or("missing value after --tracy-wait-ms")?;
                tracy_wait_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --tracy-wait-ms value: {val}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    if !run_local && !run_live {
        run_local = true;
    }

    Ok(Config {
        run_local,
        run_live,
        delay_ms,
        iters: iters.max(2),
        concurrency: concurrency.max(1),
        tracy_wait_ms,
    })
}

fn mode_label(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::ColdHttp1 => "ColdHttp1",
        TransportMode::PooledHttp1 => "PooledHttp1",
        TransportMode::PooledHttp2 => "PooledHttp2",
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

fn percentile_ms(values: &[Duration], pct: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort();
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    ms(sorted[idx.min(sorted.len() - 1)])
}

fn mean_ms(values: &[Duration]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let total: Duration = values.iter().copied().sum();
    ms(total) / (values.len() as f64)
}

async fn run_one(url: &HttpUrl, mode: TransportMode) -> Result<Sample, String> {
    let start = Instant::now();
    let timeouts = HttpTimeouts::try_new(
        Duration::from_secs(10),
        Duration::from_secs(15),
        Duration::from_secs(15),
        4 * 1024 * 1024,
    )
    .map_err(|e| e.to_string())?;
    let stream = open_http_stream_with_mode(url, "GET", &[], &[], timeouts, None, mode)
        .await
        .map_err(|e| e.into_message())?;
    let timings = stream.timings.clone();
    let _ = stream.read_all().await.map_err(|e| e.to_string())?;
    Ok(Sample {
        timings,
        full_body: start.elapsed(),
    })
}

async fn run_bench_case(
    name: &str,
    url: &HttpUrl,
    mode: TransportMode,
    iters: usize,
    concurrency: usize,
) {
    clear_http_connection_pool();

    let seq_start = Instant::now();
    let mut seq_samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        match run_one(url, mode).await {
            Ok(sample) => seq_samples.push(sample),
            Err(err) => {
                println!(
                    "  [{name:<10} | {:<11}] sequential error: {err}",
                    mode_label(mode)
                );
                return;
            }
        }
        #[cfg(feature = "tracy")]
        allen_http::tracy_frame_mark();
    }
    let seq_wall = seq_start.elapsed();

    clear_http_connection_pool();
    let conc_start = Instant::now();
    let mut set = JoinSet::new();
    for _ in 0..concurrency {
        let u = url.clone();
        set.spawn(async move { run_one(&u, mode).await });
    }
    let mut conc_samples = Vec::with_capacity(concurrency);
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(sample)) => conc_samples.push(sample),
            Ok(Err(err)) => {
                println!(
                    "  [{name:<10} | {:<11}] concurrent error: {err}",
                    mode_label(mode)
                );
                return;
            }
            Err(join_err) => {
                println!(
                    "  [{name:<10} | {:<11}] join error: {join_err}",
                    mode_label(mode)
                );
                return;
            }
        }
    }
    let conc_wall = conc_start.elapsed();

    let first = &seq_samples[0].timings;
    let warm_setups: Vec<Duration> = seq_samples[1..]
        .iter()
        .map(|s| s.timings.total_setup)
        .collect();
    let seq_reused = seq_samples
        .iter()
        .filter(|s| s.timings.reused_connection)
        .count();

    let conc_setups: Vec<Duration> = conc_samples.iter().map(|s| s.timings.total_setup).collect();
    let conc_reused = conc_samples
        .iter()
        .filter(|s| s.timings.reused_connection)
        .count();
    let conc_bodies: Vec<Duration> = conc_samples.iter().map(|s| s.full_body).collect();

    let tls_ver = first.tls_version.as_deref().unwrap_or("-");
    let kx = first.tls_kx_group.as_deref().unwrap_or("-");
    let cipher = first.tls_cipher_suite.as_deref().unwrap_or("-");

    println!(
        "  {name:<10} | {:<11} | proto={} tls={} kx={} cipher={}",
        mode_label(mode),
        first.http_version,
        tls_ver,
        kx,
        cipher
    );
    println!(
        "    seq ({iters}x): cold_setup={:.2}ms (dns={:.2} tcp={:.2} tls={:.2} hdr={:.2}) | warm_setup p50={:.2}ms p95={:.2}ms mean={:.2}ms | reused={seq_reused}/{iters} | wall={:.2}ms",
        ms(first.total_setup),
        ms(first.dns),
        ms(first.tcp_connect),
        ms(first.tls_handshake),
        ms(first.response_headers),
        percentile_ms(&warm_setups, 0.50),
        percentile_ms(&warm_setups, 0.95),
        mean_ms(&warm_setups),
        ms(seq_wall),
    );
    println!(
        "    conc ({concurrency}x): setup p50={:.2}ms p95={:.2}ms | body p95={:.2}ms | reused={conc_reused}/{concurrency} | wall={:.2}ms",
        percentile_ms(&conc_setups, 0.50),
        percentile_ms(&conc_setups, 0.95),
        percentile_ms(&conc_bodies, 0.95),
        ms(conc_wall),
    );
}

async fn spawn_local_server(
    delay_ms: u64,
) -> Result<(HttpUrl, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let delay = Duration::from_millis(delay_ms);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        Some(p) => p + 4,
                        None => return,
                    };
                    buf.drain(..end);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"ok\":1}\n";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let url = HttpUrl::try_new(format!("http://{addr}/bench"))?;
    Ok((url, handle))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = parse_args()?;

    #[cfg(feature = "tracy")]
    {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(allen_http::tracy_layer())
            .try_init();
        if cfg.tracy_wait_ms > 0 && !allen_http::is_tracy_connected() {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(cfg.tracy_wait_ms);
            while tokio::time::Instant::now() < deadline && !allen_http::is_tracy_connected() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    if cfg.run_local {
        println!(
            "=== Local Loopback Benchmark (delay={}ms, iters={}, concurrency={}) ===",
            cfg.delay_ms, cfg.iters, cfg.concurrency
        );
        let (url, srv) = spawn_local_server(cfg.delay_ms).await?;
        for mode in [TransportMode::ColdHttp1, TransportMode::PooledHttp1] {
            run_bench_case("local", &url, mode, cfg.iters, cfg.concurrency).await;
        }
        srv.abort();
        println!();
    }

    if cfg.run_live {
        println!(
            "=== Live Provider Transport Benchmark (iters={}, concurrency={}) ===",
            cfg.iters, cfg.concurrency
        );
        for (name, raw_url) in LIVE_ENDPOINTS {
            let url = HttpUrl::try_new((*raw_url).to_owned())?;
            for mode in [
                TransportMode::ColdHttp1,
                TransportMode::PooledHttp1,
                TransportMode::PooledHttp2,
            ] {
                run_bench_case(name, &url, mode, cfg.iters, cfg.concurrency).await;
            }
            println!();
        }
    }

    #[cfg(feature = "tracy")]
    if cfg.tracy_wait_ms > 0 && allen_http::is_tracy_connected() {
        tokio::time::sleep(Duration::from_millis(cfg.tracy_wait_ms.min(500))).await;
    }
    #[cfg(not(feature = "tracy"))]
    let _ = cfg.tracy_wait_ms;

    Ok(())
}
