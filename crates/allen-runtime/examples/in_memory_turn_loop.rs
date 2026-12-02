//! Demonstrates a zero-network `SessionRuntime` turn backed by `InMemoryStore`,
//! an in-process mock `ModelProvider`, a `RuntimeHook`, and an atomic `StepCommit`.

#![forbid(unsafe_code)]

use allen_model::provider::{
    CompletionRequest, CompletionResponse, ModelProvider, StopReason, StreamEvent, WireProtocol,
};
use allen_policy::policy::{
    Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate,
};
use allen_policy::spend::BudgetLimits;
use allen_runtime::tools::StaticToolRegistry;
use allen_runtime::{
    AfterModelCallContext, ModelCallContext, PromptPrefix, RuntimeHook, RuntimeOptions,
    SessionRuntime, TurnStopReason,
};
use allen_store::{CommandStore, InMemoryStore, LeaseStore, OwnerId, SessionStore, StepCommit};
use allen_types::ids::{EntryId, SessionId, SessionRevision, TenantId};
use allen_types::money::{MicroUsd, TokenUsage};
use allen_types::session::{ContentBlock, SessionEntry, SessionEntryPayload, ThinkingLevel};
use futures_util::stream::{self, BoxStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::watch;

struct DeterministicMockProvider;

impl ModelProvider for DeterministicMockProvider {
    fn stream(&self, request: CompletionRequest) -> BoxStream<'static, StreamEvent> {
        let model_id = request.model_id;
        let reply = format!("Verified offline turn for request {}", request.request_id);
        let response = CompletionResponse {
            content: vec![ContentBlock::text(reply.clone())],
            stop_reason: StopReason::Stop,
            usage: TokenUsage {
                input_tokens: 42,
                output_tokens: 12,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            reported_cost: Some(MicroUsd::try_from_micros(500).expect("valid micros")),
            answering_provider: Some("mock-in-process".to_owned()),
            model_id,
        };
        Box::pin(stream::iter([
            StreamEvent::TextDelta(reply),
            StreamEvent::Done(response),
        ]))
    }
}

#[derive(Default)]
struct AuditHook {
    before_calls: AtomicUsize,
    after_calls: AtomicUsize,
}

impl RuntimeHook for AuditHook {
    fn on_before_model_call(&self, _ctx: &mut ModelCallContext<'_>) {
        self.before_calls.fetch_add(1, Ordering::Relaxed);
    }

    fn on_after_model_call(&self, ctx: &AfterModelCallContext<'_>) {
        self.after_calls.fetch_add(1, Ordering::Relaxed);
        println!(
            "RuntimeHook observed turn={} cost={} micros",
            ctx.turn,
            ctx.cost.as_micros()
        );
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(InMemoryStore::new());
    let tenant = TenantId::try_new("org:demo")?;
    let session = SessionId::try_new("sess:in-memory-example")?;
    let owner = OwnerId::try_new("example-worker-1")?;

    store.create_session(&tenant, &session, None).await?;
    let lease = store
        .acquire_session_lease(&tenant, &session, &owner, Duration::from_secs(30))
        .await?;

    // Commit an initial metadata checkpoint atomically via `StepCommit`.
    let seed_entry = SessionEntry {
        tenant_id: tenant.clone(),
        session_id: session.clone(),
        entry_id: EntryId::try_new("entry-seed-1")?,
        parent_entry_id: None,
        run_id: Some(lease.run_id().clone()),
        created_at_ms: 1_700_000_000_000,
        payload: SessionEntryPayload::Custom {
            custom_type: "example:checkpoint".to_owned(),
            payload: serde_json::json!({ "stage": "pre-turn" }),
        },
    };
    let seeded = store
        .commit_step(
            &lease,
            StepCommit {
                entries: vec![seed_entry],
                ..StepCommit::empty(SessionRevision::INITIAL)
            },
        )
        .await?;
    assert_eq!(seeded.new_revision, SessionRevision::from_u64(1));

    let ceiling = PolicyCeiling::try_new(
        ExecutionRole::Auditor,
        vec![EffectClass::ReadFs],
        Allowlist::deny_all(),
        Allowlist::deny_all(),
        Allowlist::deny_all(),
        Some(MicroUsd::from_usd(1.0)?),
        0,
    )?;
    let gate = Arc::new(StaticPolicyGate::new(ceiling, 1));
    let tools = Arc::new(StaticToolRegistry::try_new(vec![])?);
    let provider = Arc::new(DeterministicMockProvider);
    let hook = Arc::new(AuditHook::default());

    let runtime = SessionRuntime::builder(Arc::clone(&store), provider, gate, tools).build();
    let options = RuntimeOptions::new("mock-model-v1", WireProtocol::AnthropicMessages)
        .with_thinking(ThinkingLevel::Off)
        .with_limits(BudgetLimits {
            hard_cost_cap: Some(MicroUsd::from_usd(1.0)?),
            ..BudgetLimits::default()
        })
        .with_runtime_hook(Arc::clone(&hook) as Arc<dyn RuntimeHook>);

    let (_tx, cancel) = watch::channel(false);
    let outcome = runtime
        .run_once(
            lease,
            PromptPrefix::stable_only("You are an offline verification assistant."),
            vec![ContentBlock::text("Report readiness.")],
            options,
            cancel,
        )
        .await?;

    assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
    assert_eq!(hook.before_calls.load(Ordering::Relaxed), 1);
    assert_eq!(hook.after_calls.load(Ordering::Relaxed), 1);

    let branch = store.load_branch(&tenant, &session, None).await?;
    println!(
        "Completed turn: stop_reason={:?}, revision={}, branch_entries={}, spent_micros={}",
        outcome.stop_reason,
        branch.revision,
        branch.entries.len(),
        outcome.budget.committed_cost.as_micros()
    );
    Ok(())
}
