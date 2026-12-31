---
name: allen-agent-service
description: Scaffold and verify a self-hosted Rust AI agent service using the MIT OR Apache-2.0 allen-agent crate stack with GuardApprovalHook pauses, exact integer MicroUsd budgets, origin-pinned CredentialGrant HTTP requests, and out-of-band typed decide() calls.
---

# Allen Rust Agent Service Cookbook

Use this guide to scaffold a complete, self-hosted Rust agent service on the **Allen** crate stack (`MIT OR Apache-2.0`, Rust edition `2024`, MSRV `1.94`, `#![forbid(unsafe_code)]`) in a single pass. All orchestration, persistence (`InMemoryStore` or single-node `sqlite`), HTTP transport, secret management, and spend caps run inside your own process with zero hosted control-plane lock-in.

## 1. Crate Architecture & Dependency Selection

Pick Layer 4 (`allen-agent`) as the primary entry point and layer in lower crates only for direct extension points:

| Crate | Purpose | Key Features |
| --- | --- | --- |
| `allen-agent` | High-level builder, session lifecycle, confined coding tools, `GuardApprovalHook`, `decide()` | `coding-tools` (default), `sqlite`, `profiling`, `tracy` |
| `allen-http` | Pooled HTTP/1.1 + HTTP/2 + post-quantum TLS client, SSRF egress, write-only `CredentialGrant` | `tracy` |
| `allen-runtime` | `SessionRuntime`, custom `Tool` / `TypedTool` adapters, `RuntimeHook`, `UsageMetricsSink`, `decide()` | `profiling`, `schemars`, `tracy` |
| `allen-credentials` | `LayeredCredentialProvider`, `0600` credential bundles, `load_grant_store_from_file` | — |
| `allen-model` | Five-dialect streaming transports, `ResidencyPolicy`, `ScriptedProvider` test double | `http` (default) |
| `allen-types` | `MicroUsd`, `SecretString`, `HttpUrl`, `SessionId`, `TenantId`, `ToolDeclaration` | `schemars` |

### `Cargo.toml` for a Service Binary

> **Crate versions:** Published `1.7.3` crates across all 11 workspace packages on crates.io cover `Agent` (with confined `read`/`write`/`edit`/`bash`/`ls`/`find`/`grep`, `JsonOutputCheck`, full `ProviderPolicy`/retry/pricing/sampling controls, and multi-session `SharedSpendLedger`), `SessionRuntime`, `GuardApprovalHook`, integer `MicroUsd` budgets (`UsageView` and `checked_estimate`), `allen_http::grants::CredentialGrant`, `allen_credentials::grants::load_grant_store_from_file`, out-of-band `decide()` with `SharedSpendLedger::try_reserve` / `SpendReservation`, one-shot `final_turn_prompt` synthesis at `max_turns`, `assert_prefix_stable`, and `RetryingModelProvider` / `RetryPolicy` with OpenAI Direct ZDR and `ToolDeclaration::strict` wire parity.

```toml
[package]
name = "my-agent-service"
version = "0.1.0"
edition = "2024"
rust-version = "1.94"

[dependencies]
allen-agent = { version = "1.7", features = ["sqlite"] }
allen-credentials = "1.7"
allen-http = "1.7"
allen-policy = "1.7"
allen-runtime = "1.7"
allen-types = "1.7"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1.48", features = ["rt-multi-thread", "macros", "sync"] }

[dev-dependencies]
allen-model = "1.7"
```

Pin a `rev` or use local `path = "../allen/crates/..."` entries in production builds, and drop `features = ["sqlite"]` from `allen-agent` if you want the pure in-memory `InMemoryStore` default with zero SQLite linkage.

---

## 2. Core Invariants You Must Preserve

1. **Fail-closed approvals (`GuardApprovalHook`):** Enabled by default on `Agent::builder()`. Shell commands matching risky patterns (`rm -rf`, force pushes, raw disk writes) and writes targeting sensitive paths (`.env`, `.ssh/`, `auth.json`, `.git/hooks/`) pause turn execution with `StopReason::AwaitingApproval(PendingApproval)`. Present `pending.tool_name`, `pending.summary`, `pending.targets`, and `pending.action_sha256` to an operator or policy service, then resume with `session.approve(&pending.approval_id)` or `session.deny(&pending.approval_id, reason)` (or configure `.on_approval(...)`). Never pass `.allow_unguarded_effects()` outside an isolated disposable container.
2. **Exact integer spend (`MicroUsd`):** Money arithmetic uses integer micro-USD (`$1.00 = 1_000_000 MicroUsd`). Configure `.with_max_spend(...)` or `.with_limits(BudgetLimits { ... })`. Never convert budgets to `f64` for limit enforcement.
3. **Origin-pinned write-only HTTP grants (`CredentialGrant`):** Never inject bearer tokens, API keys, or Basic passwords into LLM prompts or model-visible environment variables. Register `CredentialGrant` entries (requiring secrets of at least `MIN_GRANT_SECRET_LEN = 4` bytes) in an `InMemoryGrantStore` (or custom `CredentialGrantStore`), execute outbound requests with `granted_http_request`, and let `allen-http` pin DNS, block cross-origin redirects, and scrub raw, percent-encoded (`%XX`), Base64, JSON-escaped `\/`, and `Basic` encodings from responses.
4. **Out-of-band classification (`decide()`):** Use `agent.decide(...)` or `session.decide(...)` when you need typed booleans, enums, numbers, or JSON Schema objects (with top-level `additionalProperties: false`) without mutating `AgentStore` conversation entries. `decide()` enforces the non-downgradeable `ResidencyPolicy` floor, shares one `SharedSpendLedger` cumulative `MicroUsd` budget cap with `session.send()` (charging consumed tokens even on malformed output), and forwards metrics to `UsageMetricsSink`.

---

## 3. Step-by-Step Service Cookbook (`src/main.rs`)

The complete service below builds a workspace-confined agent backed by SQLite sessions, registers a custom policy-gated `TypedTool` that executes an origin-pinned `CredentialGrant` HTTP call, runs an out-of-band `decide()` pre-check, handles a `GuardApprovalHook` pause loop, and exits cleanly.

```rust
use std::sync::Arc;

use allen_agent::prelude::*;
use allen_http::{
    EgressPolicy, HttpMethod, SafeHttpConfig,
    grants::{
        CredentialGrant, GrantAllowPolicy, GrantKind, GrantName, GrantedHttpRequest,
        InMemoryGrantStore, OriginPattern, granted_http_request,
    },
};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, ToolDescribeError, ToolOutput, TypedTool, TypedToolAdapter};
use allen_types::{http::HttpUrl, tool::ToolDeclaration};
use serde::Deserialize;

#[derive(Deserialize)]
struct IssueLookupArgs {
    repo: String,
    issue_number: u64,
}

struct IssueLookupTool {
    grants: Arc<InMemoryGrantStore>,
    grant_name: GrantName,
    caller_id: String,
    identity: ToolIdentity,
}

impl IssueLookupTool {
    const DESCRIPTION: &str =
        "Fetch metadata for a specific repository issue through an origin-pinned credential grant.";

    fn new(grants: Arc<InMemoryGrantStore>, grant_name: GrantName, caller_id: impl Into<String>) -> Self {
        let decl = ToolDeclaration {
            name: "lookup_issue".to_owned(),
            description: Self::DESCRIPTION.to_owned(),
            parameters: Self::schema(),
            strict: Some(false),
        };
        let identity = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "my-agent-service::lookup_issue@v1".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            grants,
            grant_name,
            caller_id: caller_id.into(),
            identity,
        }
    }

    fn schema() -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["repo", "issue_number"],
            "properties": {
                "repo": { "type": "string", "minLength": 1 },
                "issue_number": { "type": "integer", "minimum": 1 }
            }
        })
    }
}

impl TypedTool for IssueLookupTool {
    type Args = IssueLookupArgs;

    fn identity(&self) -> ToolIdentity {
        self.identity.clone()
    }

    fn description(&self) -> &str {
        Self::DESCRIPTION
    }

    fn parameters_schema(&self) -> serde_json::Value {
        Self::schema()
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkRead
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe_typed(
        &self,
        args: &Self::Args,
        raw: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        if !args.repo.contains('/') || args.repo.contains("..") {
            return Err(ToolDescribeError::InvalidArgument {
                name: "repo",
                reason: "expected owner/name without path traversal".to_owned(),
            });
        }
        Ok(ActionDescriptor::new(
            self.identity.clone(),
            EffectClass::NetworkRead,
            vec![format!("issue:{}:{}", args.repo, args.issue_number)],
            raw,
        ))
    }

    fn execute_typed(
        &self,
        args: Self::Args,
        _permit: Permit,
        _gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolOutput> + Send + 'static>> {
        let grants = Arc::clone(&self.grants);
        let grant_name = self.grant_name.clone();
        let caller_id = self.caller_id.clone();

        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let endpoint = format!(
                "https://api.example.com/repos/{}/issues/{}",
                args.repo, args.issue_number
            );
            let url = match HttpUrl::try_new(&endpoint) {
                Ok(u) => u,
                Err(err) => return ToolOutput::err(format!("invalid endpoint url: {err}")),
            };
            let req = GrantedHttpRequest::new(HttpMethod::Get, url);
            let cfg = SafeHttpConfig {
                egress: EgressPolicy::PublicOnly,
                ..SafeHttpConfig::default()
            };
            match granted_http_request(grants.as_ref(), &caller_id, &grant_name, req, cfg).await {
                Ok(resp) => {
                    let text = String::from_utf8_lossy(&resp.body);
                    ToolOutput::ok(format!("HTTP {}\n{}", resp.status, text), false)
                }
                Err(err) => ToolOutput::err(format!("granted http request failed: {err}")),
            }
        })
    }
}

fn build_grant_store() -> Result<(Arc<InMemoryGrantStore>, GrantName), Box<dyn std::error::Error>> {
    let grant_name = GrantName::try_new("issue-tracker")?;
    let raw_token = std::env::var("ISSUE_TRACKER_TOKEN")
        .unwrap_or_else(|_| "demo-credential-placeholder".to_owned());

    let grant = CredentialGrant::try_new(
        grant_name.clone(),
        GrantKind::bearer(),
        vec![OriginPattern::try_new("https://api.example.com")?],
        GrantAllowPolicy::single("triage-worker")?,
        SecretString::try_new(raw_token)?,
    )?;
    Ok((Arc::new(InMemoryGrantStore::new().with_grant(grant)), grant_name))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (grants, grant_name) = build_grant_store()?;
    let lookup_tool: Arc<dyn Tool> = Arc::new(TypedToolAdapter::new(IssueLookupTool::new(
        grants,
        grant_name,
        "triage-worker",
    )));

    // Model configuration resolves from ALLEN_MODEL + provider API key env vars
    // (or override explicitly via .with_model("anthropic/claude-sonnet-4-5") + .with_api_key(...)).
    let agent = Agent::builder()
        .in_dir(".")
        .with_read_only_tools()
        .with_tool(lookup_tool)
        .with_sqlite("./agent-state/sessions.sqlite")
        .with_model_from_env()
        .with_residency(ResidencyPolicy::us())
        .with_max_spend(MicroUsd::from_usd(1.50)?)
        .with_max_turns(12)
        .on_event(|event| {
            if let AgentEvent::TextDelta { delta } = event {
                eprint!("{delta}");
            }
        })
        .build()?;

    // 1. Out-of-band classification (zero AgentStore reads/writes).
    let decision = agent
        .decide(
            "Issue #42 mentions unexpected 502 responses after rotating TLS certificates.",
            [
                ("requires_escalation", DecisionQuestion::Bool),
                (
                    "severity",
                    DecisionQuestion::Enum(vec!["low".into(), "medium".into(), "high".into()]),
                ),
                ("confidence", DecisionQuestion::Number),
                (
                    "triage",
                    DecisionQuestion::JsonSchema(serde_json::json!({
                        "type": "object",
                        "required": ["component", "tags"],
                        "additionalProperties": false,
                        "properties": {
                            "component": { "type": "string", "minLength": 1 },
                            "tags": { "type": "array", "items": { "type": "string" } }
                        }
                    })),
                ),
            ],
        )
        .await?;

    if decision.get_bool("requires_escalation") == Some(true) {
        let mut session = agent.start().await?;
        let mut out = session
            .send("Inspect Cargo.toml and issue #42 in example/repo, then draft a remediation note.")
            .await?;

        while let StopReason::AwaitingApproval(pending) = out.stop_reason {
            println!(
                "Approval requested for tool `{}` on {:?}: {}",
                pending.tool_name, pending.targets, pending.summary
            );
            // Replace policy check with interactive CLI or API approval before approving.
            out = session
                .deny(&pending.approval_id, "dry-run approval handler")
                .await?;
        }

        // Session-scoped decide() preserves conversation branch history while sharing budget cap.
        let follow_up_check = session
            .decide("Is the drafted summary ready for operator signoff?", [("ready", DecisionQuestion::Bool)])
            .await?;
        println!("Ready: {:?}, total_cost: {}", follow_up_check.get_bool("ready"), session.total_cost());
        session.close().await?;
    }

    Ok(())
}
```

---

## 4. Additional Patterns

### Loading `CredentialGrant` Bundles From Owner-Only JSON Files

For deployments that distribute grant configurations outside source code, use `allen-credentials`:

```rust
use std::path::Path;
use allen_credentials::grants::load_grant_store_from_file;

let store = load_grant_store_from_file(Path::new("/etc/my-service/grants.json"))?;
```

Before reading, `load_grant_store_from_file` rejects symbolic links (`symlink_metadata`) and non-regular files, enforces a `1 MiB` (`MAX_GRANT_FILE_BYTES`) size cap, verifies `(dev, ino)` continuity and owner-only permissions (`mode & 0o077 == 0` with no setuid/setgid bits—such as `0o600` or `0o400`) on Unix, and expands `$VAR` / `${VAR}` secret references while rejecting shell command substitutions (`$(...)` and backticks).

### Advanced `decide_request` With Custom Model or System Instruction

When classification calls should run on a faster or lower-cost model than the main agent loop:

```rust
use std::num::NonZeroU32;
use allen_agent::prelude::*;

let req = DecisionRequest::new(
    "Diff modifies Cargo.lock and auth middleware.",
    "claude-sonnet-4-5",
    WireProtocol::AnthropicMessages,
)
.with_system_instruction("Classify release risk strictly from the provided diff summary.")
.with_max_output_tokens(NonZeroU32::MIN.saturating_add(255))
.with_question("security_review_needed", DecisionQuestion::Bool)
.with_question(
    "risk_band",
    DecisionQuestion::Enum(vec!["low".into(), "medium".into(), "high".into()]),
);

let res = session.decide_request(req).await?;
```

### Offline Unit Testing With `ScriptedProvider`

Use `allen_model::provider::ScriptedProvider` to verify `decide()`, tool permits, approval pauses, and spend ceilings without live network calls or API keys:

```rust
use std::sync::Arc;
use allen_agent::prelude::*;
use allen_model::provider::{
    CompletionResponse, ModelProvider, ScriptedProvider, StopReason as ModelStopReason,
};
use allen_types::{money::TokenUsage, session::ContentBlock};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let provider = Arc::new(ScriptedProvider::new());
provider.push_response(CompletionResponse {
    content: vec![ContentBlock::text(r#"{"approve":true,"tier":"p1"}"#)],
    stop_reason: ModelStopReason::Stop,
    usage: TokenUsage { input_tokens: 25, output_tokens: 10, ..TokenUsage::default() },
    reported_cost: Some(MicroUsd::try_from_micros(150)?),
    answering_provider: Some("anthropic".to_owned()),
    model_id: "claude-sonnet-4-5".to_owned(),
});

let agent = Agent::builder()
    .in_dir(".")
    .with_model("anthropic/claude-sonnet-4-5")
    .with_provider(provider as Arc<dyn ModelProvider>)
    .with_residency(ResidencyPolicy::us())
    .with_max_spend(MicroUsd::from_usd(1.0)?)
    .build()?;

let result = agent
    .decide(
        "Offline unit test",
        [
            ("approve", DecisionQuestion::Bool),
            ("tier", DecisionQuestion::Enum(vec!["p0".into(), "p1".into()])),
        ],
    )
    .await?;
assert_eq!(result.get_bool("approve"), Some(true));
assert_eq!(result.get_str("tier"), Some("p1"));
# Ok(())
# }
```

---

### Opt-in durable child work

For read-only background assignments, use the [queued child SDK](../crates/allen-agent/README.md#opt-in-queued-read-only-child-jobs) with a host-approved profile, scoped parent policy, shared spend ledger and host admission permits. The host owns scheduling, exclusive parent session access, cancellation, and validated peer-wake delivery. Do not expose provider credentials or tool authority to children. Successful child output is evidence to review, not user approval. The queue is optional and does not replace the general `ChildOrchestrator` runtime port, which can support different host delegation and approval semantics.

## 5. Verification Checklist Before Shipping

Run these commands locally from your service repository:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Verify every item below passes before deployment:

- No `unwrap()` or `expect()` outside `#[cfg(test)]`.
- Every `CredentialGrant` pins exact `https://` origins (`OriginPattern`), enforces non-empty `GrantAllowPolicy` caller allowlists, and routes outbound requests through `granted_http_request` (`max_redirects = 0`).
- Every write-capable or shell-capable agent installs `GuardApprovalHook` (default on `Agent::builder()`) and checks `StopReason::AwaitingApproval`.
- Secrets live in `SecretString`, owner-only (`0600` / `0400`) regular files, or secret managers—never in logs, `AgentStore` entries, prompts, or committed source.
