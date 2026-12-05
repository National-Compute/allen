//! Process-wide tracing subscriber setup and optional Tracy profiler integration.
//!
//! When built with `--features tracy`, [`init_profiling`] attaches a [`tracing_tracy::TracyLayer`]
//! alongside standard [`tracing_subscriber`] `EnvFilter` + optional `fmt` layers so `allen-*` spans
//! appear live in Tracy (`0.15.0` protocol compatible). Without the `tracy` feature, all frame-mark
//! and connection helpers compile to zero-cost no-ops while `tracing` instrumentation remains active
//! for ordinary log/trace subscribers.

use thiserror::Error;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::ParseError;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::{SubscriberInitExt, TryInitError};

/// Configuration for [`init_profiling`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfilingConfig {
    /// Default [`EnvFilter`] directive applied when `RUST_LOG` is unset or empty.
    pub default_filter: &'static str,
    /// Emit structured log lines to `stderr`.
    pub enable_fmt: bool,
    /// Attach `tracing_tracy::TracyLayer` when built with the `tracy` feature.
    pub enable_tracy: bool,
}

impl Default for ProfilingConfig {
    fn default() -> Self {
        Self {
            default_filter: "info",
            enable_fmt: true,
            enable_tracy: cfg!(feature = "tracy"),
        }
    }
}

impl ProfilingConfig {
    /// Overrides the fallback filter directive used when `RUST_LOG` is unset or empty.
    #[must_use]
    pub const fn with_default_filter(mut self, filter: &'static str) -> Self {
        self.default_filter = filter;
        self
    }

    /// Enables or disables the `stderr` `fmt` subscriber layer.
    #[must_use]
    pub const fn with_fmt(mut self, enable: bool) -> Self {
        self.enable_fmt = enable;
        self
    }

    /// Enables or disables the `TracyLayer` (effective only when compiled with `--features tracy`).
    #[must_use]
    pub const fn with_tracy(mut self, enable: bool) -> Self {
        self.enable_tracy = enable;
        self
    }
}

/// Failure returned by [`init_profiling`].
#[derive(Debug, Error)]
pub enum ProfilingError {
    /// The `RUST_LOG` or default filter string failed to parse.
    #[error("invalid tracing filter directive: {0}")]
    InvalidFilter(#[from] ParseError),
    /// Installing the global default subscriber failed (for example, one is already installed).
    #[error("failed to initialize global tracing subscriber: {0}")]
    Init(#[from] TryInitError),
}

/// Initializes the global `tracing` subscriber from `config` and `RUST_LOG`.
///
/// # Errors
///
/// Returns [`ProfilingError::InvalidFilter`] if `RUST_LOG` or `config.default_filter` fails to
/// parse, or [`ProfilingError::Init`] if another global subscriber is already registered.
pub fn init_profiling(config: ProfilingConfig) -> Result<(), ProfilingError> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(raw) if !raw.trim().is_empty() => EnvFilter::try_new(raw)?,
        _ => EnvFilter::try_new(config.default_filter)?,
    };

    let fmt_layer = config.enable_fmt.then(|| {
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_target(true)
    });

    #[cfg(feature = "tracy")]
    let tracy_layer = config.enable_tracy.then(tracing_tracy::TracyLayer::default);

    let registry = tracing_subscriber::registry().with(filter).with(fmt_layer);

    #[cfg(feature = "tracy")]
    let registry = registry.with(tracy_layer);

    registry.try_init()?;
    Ok(())
}

/// Emits a primary Tracy continuous frame mark if a Tracy client is active.
///
/// Compiles to a no-op when the `tracy` feature is disabled.
#[inline]
pub fn frame_mark() {
    #[cfg(feature = "tracy")]
    if let Some(client) = tracing_tracy::client::Client::running() {
        client.frame_mark();
    }
}

/// Emits a named secondary Tracy continuous frame mark if a Tracy client is active.
///
/// Caches each static frame name once to avoid unbounded allocations in tight loops. Compiles to a
/// no-op when the `tracy` feature is disabled.
#[inline]
pub fn secondary_frame_mark(name: &'static str) {
    #[cfg(feature = "tracy")]
    if let Some(client) = tracing_tracy::client::Client::running() {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use tracing_tracy::client::FrameName;

        static FRAME_NAMES: OnceLock<Mutex<HashMap<&'static str, FrameName>>> = OnceLock::new();
        let map = FRAME_NAMES.get_or_init(|| Mutex::new(HashMap::new()));
        let frame_name = {
            let mut guard = map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard
                .entry(name)
                .or_insert_with(|| FrameName::new_leak(name.to_owned()))
        };
        client.secondary_frame_mark(frame_name);
    }
    #[cfg(not(feature = "tracy"))]
    let _ = name;
}

/// Returns `true` when built with `tracy` and an external Tracy viewer/capture tool is connected.
#[must_use]
#[inline]
pub fn is_tracy_connected() -> bool {
    #[cfg(feature = "tracy")]
    {
        tracing_tracy::client::Client::is_connected()
    }
    #[cfg(not(feature = "tracy"))]
    {
        false
    }
}

/// Waits up to `timeout` for a Tracy viewer or `tracy-capture` instance to attach.
///
/// Returns `true` once [`is_tracy_connected`] reports an active connection, or `false` if
/// `timeout` expires first (or immediately when compiled without `--features tracy`).
pub async fn wait_for_tracy_connection(timeout: std::time::Duration) -> bool {
    #[cfg(feature = "tracy")]
    {
        if is_tracy_connected() {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if is_tracy_connected() {
                return true;
            }
        }
        is_tracy_connected()
    }
    #[cfg(not(feature = "tracy"))]
    {
        let _ = timeout;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_marks_and_connection_probe_are_safe_without_subscriber() {
        frame_mark();
        secondary_frame_mark("test-secondary-frame");
        let _connected = is_tracy_connected();
        let cfg = ProfilingConfig::default()
            .with_default_filter("warn")
            .with_fmt(false)
            .with_tracy(false);
        assert_eq!(cfg.default_filter, "warn");
        assert!(!cfg.enable_fmt);
        assert!(!cfg.enable_tracy);
    }
}
