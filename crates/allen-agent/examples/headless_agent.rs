//! Minimal headless agent CLI example exercising `allen-agent`.
//!
//! Run offline smoke tests without any API keys:
//! - `cargo run --locked -p allen-agent --example headless_agent -- --show-prompt`
//! - `cargo run --locked -p allen-agent --example headless_agent -- --demo`
//! - `cargo run --locked -p allen-agent --example headless_agent -- --demo --json`
//!
//! Run against a live provider (using `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, etc.):
//! - `cargo run --locked -p allen-agent --example headless_agent -- --model anthropic/claude-sonnet-4-5 "Summarize Cargo.toml"`

use allen_agent::prelude::*;
use allen_model::provider::{CompletionResponse, ScriptedProvider, StopReason as ModelStopReason};
use allen_types::money::TokenUsage;
use allen_types::session::ContentBlock;
use clap::Parser;
use serde_json::json;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "headless_agent",
    version,
    about = "Minimal Layer 4 allen-agent CLI and interactive REPL"
)]
struct CliArgs {
    /// Workspace root (defaults to current directory).
    #[arg(long, value_name = "PATH")]
    dir: Option<PathBuf>,

    /// Model spec (<provider/model>, defaults to ALLEN_MODEL / provider API key env vars).
    #[arg(long, value_name = "PROVIDER/MODEL")]
    model: Option<String>,

    /// Maximum assistant turns per prompt (defaults to 32).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    max_turns: Option<u32>,

    /// Hard spend limit in USD.
    #[arg(long, value_name = "USD")]
    max_usd: Option<f64>,

    /// Register only `read` instead of `read`, `write`, `edit`, and `bash`.
    #[arg(long)]
    read_only: bool,

    /// Print the assembled Pi system prompt and exit.
    #[arg(long)]
    show_prompt: bool,

    /// Emit live AgentEvent JSONL lines on stdout.
    #[arg(long)]
    json: bool,

    /// Run an offline scripted turn exercising read, write, edit, and bash.
    #[arg(long)]
    demo: bool,

    /// Optional prompt to execute single-shot (omit to start a multi-turn stdin REPL).
    #[arg(value_name = "PROMPT")]
    prompt: Vec<String>,
}

impl CliArgs {
    fn prompt_text(&self) -> Option<String> {
        if self.prompt.is_empty() {
            None
        } else {
            Some(self.prompt.join(" "))
        }
    }
}

fn print_json_event(ev: &AgentEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        println!("{line}");
    }
}

fn build_demo_provider() -> Arc<ScriptedProvider> {
    let provider = Arc::new(ScriptedProvider::new());
    let mk_usage = || TokenUsage {
        input_tokens: 60,
        output_tokens: 20,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
    };

    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "demo_write".to_owned(),
            name: "write".to_owned(),
            arguments: json!({
                "path": "demo_notes.txt",
                "content": "alpha\nbeta\ngamma\n"
            }),
        }],
        stop_reason: ModelStopReason::ToolUse,
        usage: mk_usage(),
        reported_cost: None,
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "demo_read".to_owned(),
            name: "read".to_owned(),
            arguments: json!({
                "path": "demo_notes.txt",
                "offset": 2,
                "limit": 2
            }),
        }],
        stop_reason: ModelStopReason::ToolUse,
        usage: mk_usage(),
        reported_cost: None,
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "demo_edit".to_owned(),
            name: "edit".to_owned(),
            arguments: json!({
                "path": "demo_notes.txt",
                "old_text": "beta",
                "new_text": "BETA_UPDATED"
            }),
        }],
        stop_reason: ModelStopReason::ToolUse,
        usage: mk_usage(),
        reported_cost: None,
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::ToolCall {
            id: "demo_bash".to_owned(),
            name: "bash".to_owned(),
            arguments: json!({
                "command": "cat demo_notes.txt"
            }),
        }],
        stop_reason: ModelStopReason::ToolUse,
        usage: mk_usage(),
        reported_cost: None,
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    provider.push_response(CompletionResponse {
        content: vec![ContentBlock::text(
            "Demo complete: created, read, edited, and verified demo_notes.txt.",
        )],
        stop_reason: ModelStopReason::Stop,
        usage: mk_usage(),
        reported_cost: None,
        answering_provider: Some("anthropic".to_owned()),
        model_id: "claude-sonnet-4-5".to_owned(),
    });

    provider
}

fn configure_builder(
    cli: &CliArgs,
    workspace: &std::path::Path,
    override_provider: Option<Arc<dyn ModelProvider>>,
    fallback_model_when_unset: Option<&str>,
) -> Result<AgentBuilder, String> {
    let mut builder = Agent::builder().in_dir(workspace);
    builder = if cli.read_only {
        builder.with_read_only_tools()
    } else {
        builder.with_coding_tools()
    };

    if let Some(turns) = cli.max_turns {
        builder = builder.with_max_turns(turns);
    }
    if let Some(usd) = cli.max_usd {
        let cap = MicroUsd::from_usd(usd).map_err(|e| format!("invalid --max-usd: {e}"))?;
        builder = builder.with_max_spend(cap);
    }

    if let Some(ref model) = cli.model {
        builder = builder.with_model(model);
    } else if let Some(fallback) = fallback_model_when_unset {
        builder = builder.with_model(fallback);
    } else {
        builder = builder.with_model_from_env();
    }

    if let Some(provider) = override_provider {
        builder = builder.with_provider(provider);
    }

    if cli.json {
        builder = builder.on_event(|ev| print_json_event(&ev));
    }

    Ok(builder)
}

async fn resolve_output_loop(
    session: &mut AgentSession,
    mut output: AgentOutput,
    json_mode: bool,
) -> Result<AgentOutput, AgentError> {
    let stdin = io::stdin();
    while let StopReason::AwaitingApproval(ref pending) = output.stop_reason {
        if !json_mode {
            eprintln!(
                "\n[approval required] tool={} id={} summary={}",
                pending.tool_name, pending.approval_id, pending.summary
            );
            if !pending.targets.is_empty() {
                eprintln!("  targets: {}", pending.targets.join(", "));
            }
            eprint!("Approve execution? [y/N]: ");
            let _ = io::stderr().flush();
        } else {
            // In non-interactive --json single-shot runs, let caller inspect the JSON event/stop.
            return Ok(output);
        }

        let mut line = String::new();
        let read_bytes = stdin.lock().read_line(&mut line).unwrap_or(0);
        if read_bytes == 0 {
            output = session
                .deny(&pending.approval_id, "EOF while awaiting approval")
                .await?;
            break;
        }
        let answer = line.trim().to_ascii_lowercase();
        let id = pending.approval_id.clone();
        if answer == "y" || answer == "yes" {
            output = session.approve(&id).await?;
        } else {
            output = session.deny(&id, "denied by operator").await?;
        }
    }
    Ok(output)
}

async fn run_cli() -> Result<(), String> {
    let cli = CliArgs::parse();

    if cli.show_prompt {
        let dir = cli.dir.clone().unwrap_or_else(|| PathBuf::from("."));
        let dummy_provider: Arc<dyn ModelProvider> = Arc::new(ScriptedProvider::new());
        let model = cli
            .model
            .as_deref()
            .unwrap_or("anthropic/claude-sonnet-4-5");
        let agent = configure_builder(&cli, &dir, Some(dummy_provider), Some(model))?
            .build()
            .map_err(|e| e.to_string())?;
        println!("{}", agent.system_prompt());
        return Ok(());
    }

    if cli.demo {
        let _temp_guard;
        let demo_dir = if let Some(ref explicit) = cli.dir {
            explicit.clone()
        } else {
            let td = tempfile::tempdir().map_err(|e| format!("tempdir error: {e}"))?;
            let path = td.path().to_path_buf();
            _temp_guard = td;
            path
        };

        let demo_provider: Arc<dyn ModelProvider> = build_demo_provider();
        let agent = configure_builder(
            &cli,
            &demo_dir,
            Some(demo_provider),
            Some("anthropic/claude-sonnet-4-5"),
        )?
        .build()
        .map_err(|e| e.to_string())?;

        let out = agent
            .run("Create, read, edit, and verify demo_notes.txt using coding tools.")
            .await
            .map_err(|e| e.to_string())?;

        if cli.json {
            if let Ok(summary) = serde_json::to_string(&out) {
                println!("{summary}");
            }
        } else {
            println!("Assistant: {}", out.text);
            println!(
                "Summary: turns={}, tool_calls={}, cost={}, stop_reason={:?}",
                out.turns,
                out.tool_calls.len(),
                out.cost.format_usd_4(),
                out.stop_reason
            );
            for tc in &out.tool_calls {
                println!(
                    "  - {} (error={}): {}",
                    tc.tool_name,
                    tc.is_error,
                    tc.output_text.replace('\n', " | ")
                );
            }
        }
        return Ok(());
    }

    let workspace = cli.dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let agent = configure_builder(&cli, &workspace, None, None)?
        .build()
        .map_err(|e| e.to_string())?;

    let mut session = agent.start().await.map_err(|e| e.to_string())?;

    if let Some(prompt) = cli.prompt_text() {
        let initial = session.send(prompt).await.map_err(|e| e.to_string())?;
        let final_out = resolve_output_loop(&mut session, initial, cli.json)
            .await
            .map_err(|e| e.to_string())?;
        if cli.json {
            if let Ok(line) = serde_json::to_string(&final_out) {
                println!("{line}");
            }
        } else {
            println!("{}", final_out.text);
        }
        if !matches!(final_out.stop_reason, StopReason::AwaitingApproval(_)) {
            session.close().await.map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    if !cli.json {
        eprintln!(
            "allen-agent REPL (dir={}, model={}, type /exit to quit)",
            agent.working_dir().display(),
            agent.model_id()
        );
    }

    let stdin = io::stdin();
    loop {
        if !cli.json {
            eprint!("\n> ");
            let _ = io::stderr().flush();
        }
        let mut line = String::new();
        let bytes = stdin.lock().read_line(&mut line).unwrap_or(0);
        if bytes == 0 {
            break;
        }
        let prompt = line.trim();
        if prompt.is_empty() {
            continue;
        }
        if prompt == "/exit" || prompt == "/quit" {
            break;
        }

        let initial = session.send(prompt).await.map_err(|e| e.to_string())?;
        let final_out = resolve_output_loop(&mut session, initial, false)
            .await
            .map_err(|e| e.to_string())?;
        if cli.json {
            if let Ok(json_line) = serde_json::to_string(&final_out) {
                println!("{json_line}");
            }
        } else {
            println!("{}", final_out.text);
        }
    }

    session.close().await.map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
