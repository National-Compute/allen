# Layer 0 — Pure Domain Core & Policy (`allen-types`, `allen-policy`)

Layer 0 splits Allen's pure, zero-I/O domain foundations across two `wasm32`-ready crates with zero Tokio, zero filesystem or network I/O, zero system clock reads, and zero SQL drivers:

- **Leaf Vocabulary & Finite State Machines:** [crates/allen-types/](../../crates/allen-types/) (`#![forbid(unsafe_code)]`, zero internal workspace dependencies)
- **Governance, Spend Guardrails & Policy Codec:** [crates/allen-policy/](../../crates/allen-policy/) (`#![forbid(unsafe_code)]`, depends only on `allen-types`)

---

## 1. Identifiers, Secrets, Time & HTTP Primitives (`allen_types`)

All entity identifiers, boundary primitives, and session records are typed newtypes in `allen-types`:

| Module | Key Types | Role |
| --- | --- | --- |
| `ids` | `TenantId`, `SessionId`, `RunId`, `CommandId`, `EntryId`, `EffectId`, `ModelId`, `ProviderId`, `OwnerFence(u64)`, `SessionRevision(u64)`, `ScopeEpochs { branch_epoch, activity_epoch }` | Explicit multi-tenant & DAG entity keys, monotonic fencing epochs (`StoreError::StaleFence`), optimistic CAS revisions, and `/tree` branch vs. activity epoch separation |
| `secret` | `SecretString` | Redacted secret wrapper (`Debug`/`Display` emit `"[REDACTED]"`, never implements `Serialize`, drop-time memory scrubbing via `zeroize`) |
| `text` | `hex_lower`, `sha256_hex`, `truncate_utf8_prefix` | Lowercase hexadecimal digest encoding, SHA-256 hex hashing, and UTF-8 char-boundary truncation shared across policy, protocol, SQLite, runtime, and harness crates |
| `time` | `PositiveDuration` | Strictly non-zero duration wrapper for timeouts, retry intervals, and lease TTLs |
| `http` | `HttpUrl`, `HeaderPair`, `HttpTimeouts` | Validated URLs, CRLF/NUL-safe headers, and explicit `connect` / `response_headers` / `idle_read` bounds |
| `residency` | `ResidencyPolicy`, `ProviderPolicy`, `ProviderRegistry`, `CachePolicy` | Jurisdictional residency, ZDR, prompt-cache retention/warming, and post-response provider verification |
| `tool` | `ToolDeclaration` | Model-visible tool JSON Schema metadata and deterministic `schema_sha256` digest |

---

## 2. Checked Integer Money & Spend Guardrails (`allen_types::money`, `allen_policy::spend`)

All monetary calculations use exact checked integer `MicroUsd` (`$1.00 = 1_000_000 MicroUsd`, ceiling `MAX_MICRO_USD = 10^18` = `$1T`) defined in `allen_types::money`. Floating-point accumulation is forbidden on spend totals.

### Core Contracts

- **`MicroUsd`, `TokenUsage` & `PricingCatalog` (`allen_types::money`):** `checked_add`, `checked_sub`, `checked_mul`, `saturating_add`, `saturating_sub`, `try_from_usd_nearest`, `try_from_usd_floor`, `try_from_usd_ceil`, `format_usd_2`, `format_usd_4`, `TokenUsage::{from_inclusive_prompt, from_exclusive_prompt, uncached_input_tokens, total_prompt_tokens, view}`, `UsageView`, `ModelPricing::{estimate, checked_estimate, CONSERVATIVE_FALLBACK}` (`$15` input / `$75` output per 1M tokens), `SpendCategory::{Inference, SandboxCompute, ExternalTool}`, and `BillingClass::{Billable, InternalNonBillable}`.
- **`BudgetSnapshot::evaluate` (`allen_policy::spend`):** Evaluates `committed_cost + reserved_in_flight` and `committed_tokens` against `BudgetLimits` (`hard_cost_cap`, `hard_token_cap`, `soft_stop_bps`). Returns `SpendVerdict::{Allow, SoftStopForFinalTurn, DenyHardLimit, FailClosed}` (overflow or `soft_stop_bps > 10_000` fails closed).
- **Conservative model-family pricing & multi-scope guardrails (`allen_policy::spend`):** `resolve_conservative_model_rates`, `estimate_conservative_cost_micros`, `resolve_effective_worker_cost`, and `evaluate_spend_guardrail_micros` enforce organization, project-window, and campaign caps alongside missing-telemetry, sub-floor bypass (`< $0.0001` reported when conservative estimate `>= $0.01`), and burn-rate anomaly guardrails (broadest blast radius first: `Organization -> ProjectWindow -> Campaign`).

---

## 3. Separation-of-Duties Policy & Request Codec (`allen_policy::policy`, `allen_policy::policy_codec`)

Three-way separation of duties distinguishes authorities, builders, and independent read-only gates (`ExecutionRole` 7x7 delegation matrix):

| Role (`ExecutionRole`) | Mutate Workspace | Spawn Children | Approve Merge | Independent Gate |
| --- | :---: | :---: | :---: | :---: |
| `Sponsor` | No | Yes | Yes | No |
| `Manager` | No | Yes | Yes | No |
| `Worker`, `Support` | Yes | No | No | No |
| `Reviewer`, `Verifier`, `Auditor` | No | No | No | Yes |

### Invariants

- **`Sponsor` is non-delegable:** `from.can_delegate_to(ExecutionRole::Sponsor)` is always `false`.
- **Monotonic `PolicyCeiling::narrow`:** Child ceilings strictly decrease `max_depth`, never increase `max_spend`, intersect `allowed_effects` and `allowed_tools`, keep `read_roots`/`write_roots` inside parent roots, and forbid write/spawn/delegate effects or non-empty `write_roots` on independent gates.
- **Synchronous `PolicyGate` (`StaticPolicyGate`):** Pure in-memory permit minting (`authorize`) and verification (`verify_permit`) bound to `policy_revision` and deterministic `ActionDescriptor::compute_digest` SHA-256.
- **`CampaignGrant`, `FrozenQualification`, `HandoffArtifact`, `ApprovalPolicy`:** Enforce cost/token/concurrency launch gates, block self-review (`evaluator_id == subject_actor_id`), require pinned snapshot digests (`frozen_digest`) for independent gate handoffs and merges, and restrict approval policies to humans (`SinglePersonHuman`, `TwoPartyHuman`).
- **`allen_policy::policy_codec` (`wasm32`-ready):** Pure chat-completions request validation and rewriting (`rewrite_chat_completions_request`, preserving lone UTF-16 surrogates while rejecting duplicate top-level JSON key smuggling), `build_provider_policy_object`, `extract_json_metadata`, `extract_sse_metadata`, incremental `SseMetadataAccumulator`, and proxy/transport-agnostic request and settlement hook contracts (`RequestHook`, `RequestContext`, `HookRejection`, `SettlementHook`, `SettledCallEvent`, `SettledCallOutcome`).

---

## 4. Finite State Machines (`allen_types::lifecycle`, `allen_types::journal`)

### Session Lifecycle (`allen_types::lifecycle::SessionLifecycleMachine`)

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Opening: BeginOpen
    Draft --> Closed: Close
    Opening --> Ready_Idle: OpenSucceeded
    Opening --> Draft: OpenFailed
    Ready_Idle --> Ready_ApplyingControl: BeginControl
    Ready_ApplyingControl --> Ready_Idle: ControlSettled
    Ready_Idle --> Ready_Running: SubmitTurn
    Ready_Running --> Ready_Running: SteerTurn
    Ready_Running --> Ready_Waiting: AwaitHuman
    Ready_Waiting --> Ready_Running: HumanResponded
    Ready_Running --> Ready_Stopping: RequestStop
    Ready_Waiting --> Ready_Stopping: RequestStop
    Ready_Running --> Ready_Idle: TurnSettled
    Ready_Stopping --> Ready_Idle: TurnSettled
    Ready_Idle --> Closed: Close
    Closed --> [*]
```

`classify_submit(state, allow_steer)` returns `WaitForLifecycleSettlement` for `Draft`, `Opening`, and `Ready(ApplyingControl)` so callers never misclassify setup or control settlement as `RejectBusy`. `Closed` is strictly absorbing across all 12 events.

### External Effect Journal (`allen_types::journal::EffectMachine`)

```mermaid
stateDiagram-v2
    [*] --> Prepared
    Prepared --> Claimed: Claim
    Prepared --> FailedBeforeDispatch: FailBeforeDispatch
    Claimed --> Observed: Observe
    Claimed --> FailedBeforeDispatch: FailBeforeDispatch
    Claimed --> Unknown: RecoverCrash
    Unknown --> Observed: ReconcileObserved
    Unknown --> FailedBeforeDispatch: ReconcileAbsent
    Observed --> [*]
    FailedBeforeDispatch --> [*]
```

`Observed` and `FailedBeforeDispatch` are strictly absorbing. `Unknown` effects cannot be re-claimed without read-only reconciliation.

---

## 5. Wire Format Stability

`allen_types::session` (`ContentBlock`, `SessionEntryPayload`, `SessionCommand`, `SessionCommandBody`, `ControlAction`, `RunStatus`, `RuntimeEvent` wiring), `allen_types::lifecycle`, `allen_types::journal`, and `allen_policy::{policy, spend}` use explicit `#[serde(tag = ..., rename_all = "snake_case")]` discriminators locked by [allen-types/tests/wire_format_golden.rs](../../crates/allen-types/tests/wire_format_golden.rs) and [allen-policy/tests/wire_format_golden.rs](../../crates/allen-policy/tests/wire_format_golden.rs). Enabling `--features schemars` derives JSON Schema directly for client code generation.

Optional delegation consumers may query a gate's effective immutable
ceiling. A gate that provides no effective ceiling cannot authorize the
queued-child typed submission tool; that tool verifies the exact host
binding before creating a native child.
