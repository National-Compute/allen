# Layer 2 — Model Transport & Credentials

Layer 2 builds model streaming and secret-safe credential resolution on top of [`allen-types`](../../crates/allen-types/README.md) and [`allen-http`](../../crates/allen-http/README.md) with zero database, filesystem sandbox, or application coupling.

## `allen-model`

- **Wire dialects (`WireProtocol`):** Incremental streaming implementations for Anthropic Messages, OpenAI Responses, OpenAI Chat Completions, OpenAI Codex Responses, and Google `generateContent`, including direct OpenAI ZDR (`store: false`), Responses `text.format` JSON Schema translation, `ToolDeclaration::strict` forwarding on Responses wires, unchanged replay of answers with encrypted reasoning to the provider, endpoint, dialect and model that wrote them (errors of such requests withhold provider text), reasoning-model temperature handling, inclusive/exclusive cached token normalization, and sanitized structured HTTP error diagnostics (`error.{type,code,param,message}`).
- **Transient retries & stream collection (`RetryPolicy`, `RetryingModelProvider`, `collect_completion`):** Bounded exponential backoff with `Retry-After` clamping for pre-payload transient `408`/`429`/`5xx` failures, inline SSE `type: "error"` frames, and unexpected live stream EOFs prior to protocol completion (`ProviderError::is_retryable`), never retrying non-transient client `4xx` responses (including `400`/`404`/auth/budget/policy refusals), residency errors, or streams that have already yielded payload deltas.
- **Residency & zero-data-retention policy:** Enforces explicit `ProviderPolicy`, US residency guarantees, prompt-cache warmup policies (`CachePolicy`), and fail-closed unknown-provider rejection.
- **Catalog & test doubles (`catalog`, `ScriptedProvider`):** Offline built-in model fallbacks (curated Pareto frontier and Pareto open-weight defaults for OpenRouter), OpenRouter Pareto query filtering (`filter_openrouter_catalog_for_query`, `OPENROUTER_PARETO_DEFAULT_MODEL_IDS`), and `/models` discovery under the default `http` feature; compiling with `--no-default-features` strips async HTTP and compiles cleanly to `wasm32-unknown-unknown`.

## `allen-credentials`

- **Layered resolution (`LayeredCredentialProvider`):** Resolves credentials in strict priority order across in-memory overrides, automatic OAuth expiry-skew refresh (`OAuthRefresher`), optional `0600` organization credential files, optional fallback files, and explicit environment variables.
- **Safe expansion, grant loading & atomic profile stores (`profile_store`, `grants`):** Expands `$VAR` / `${VAR}` references while rejecting command substitution (`$(...)` and backticks), persists per-profile `auth.json` and `models-store.json` with atomic `0600` writes, loads `1 MiB`-capped non-symlink regular JSON bundles (`mode & 0o077 == 0` owner-only permissions such as `0o600`/`0o400` on Unix) into write-only `allen_http::grants::InMemoryGrantStore` instances (`grants::load_grant_store_from_json`, `load_grant_store_from_file`, `GrantFileError`), and redacts secret values in every `Debug` and `Display` representation.

Provider completion metadata distinguishes natural stop, output length,
tool use and aborted or unrecognized completion. A stream termination marker
alone is not evidence of natural completion. Available partial content is
retained; no incomplete response is coerced into a verified child result.
