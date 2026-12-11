//! Offline read-only workspace inspection example using `allen-agent`.
//!
//! Demonstrates `with_read_only_tools()` (`read`, `ls`, `find`, `grep`), line-numbered reads,
//! `with_json_output_check()`, and `with_shared_spend_ledger()` against a deterministic
//! `ScriptedProvider`.
//!
//! Run with:
//! `cargo run -p allen-agent --example readonly_review`

#![forbid(unsafe_code)]

use allen_agent::prelude::*;
use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason as ModelStop};
use allen_types::money::TokenUsage;
use allen_types::session::ContentBlock;
use serde_json::json;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::create_dir_all(dir.path().join("src"))?;
    std::fs::write(
        dir.path().join("src/auth.rs"),
        "pub fn verify_token(token: &str) -> bool {\n    !token.is_empty()\n}\n",
    )?;

    let provider = Arc::new(ScriptedProvider::new());
    // Turn 1: list and search the workspace using built-in read-only tools.
    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "call_find".to_owned(),
            name: "find".to_owned(),
            arguments: json!({ "pattern": "*.rs" }),
        }],
        stop_reason: ModelStop::ToolUse,
        usage: TokenUsage {
            input_tokens: 150,
            output_tokens: 25,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        },
        reported_cost: Some(MicroUsd::try_from_micros(200)?),
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });
    // Turn 2: read the discovered file with 1-based line numbers.
    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "call_read".to_owned(),
            name: "read".to_owned(),
            arguments: json!({ "path": "src/auth.rs" }),
        }],
        stop_reason: ModelStop::ToolUse,
        usage: TokenUsage {
            input_tokens: 210,
            output_tokens: 20,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        },
        reported_cost: Some(MicroUsd::try_from_micros(250)?),
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });
    // Turn 3: emit validated structured JSON output.
    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::text(
            r#"{"status":"reviewed","files":["src/auth.rs"],"summary":"Verified token check on line 2."}"#,
        )],
        stop_reason: ModelStop::Stop,
        usage: TokenUsage {
            input_tokens: 280,
            output_tokens: 40,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        },
        reported_cost: Some(MicroUsd::try_from_micros(300)?),
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    let ledger = Arc::new(SharedSpendLedger::new());
    let agent = Agent::builder()
        .in_dir(dir.path())
        .with_read_only_tools()
        .with_line_numbered_reads(true)
        .with_model("anthropic/claude-sonnet-4-5")
        .with_provider(provider)
        .with_shared_spend_ledger(Arc::clone(&ledger))
        .with_max_spend(MicroUsd::try_from_micros(10_000)?)
        .with_json_output_check(JsonOutputCheck::new().with_required_keys(["status", "files"]))
        .build()?;

    let out = agent
        .run("Review all Rust files and return a JSON summary.")
        .await?;
    println!(
        "stop_reason={:?} turns={} cost={}",
        out.stop_reason, out.turns, out.cost
    );
    println!("output={}", out.text);
    println!("shared_ledger_total={}", ledger.totals().0);
    Ok(())
}
