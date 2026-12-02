# Layer 2 — Model Transport & Credentials

Layer 2 builds model streaming and secret-safe credential resolution on top of [`allen-types`](../../crates/allen-types/README.md) and [`allen-http`](../../crates/allen-http/README.md) with zero database, filesystem sandbox, or application coupling.

## `allen-model`

- **Wire dialects (`WireProtocol`):** Incremental streaming implementations for Anthropic Messages, OpenAI Responses, OpenAI Chat Completions, OpenAI Codex Responses, and Google `generateContent`.
- **Residency & zero-data-retention policy:** Enforces explicit `ProviderPolicy`, US residency guarantees, prompt-cache warmup policies (`CachePolicy`), and fail-closed unknown-provider rejection.
- **Catalog & test doubles (`catalog`, `ScriptedProvider`):** Offline built-in model fallbacks plus `/models` discovery under the default `http` feature; compiling with `--no-default-features` strips async HTTP and compiles cleanly to `wasm32-unknown-unknown`.

## `allen-credentials`

- **Layered resolution (`LayeredCredentialProvider`):** Resolves credentials in strict priority order across in-memory overrides, automatic OAuth expiry-skew refresh (`OAuthRefresher`), optional `0600` organization credential files, optional fallback files, and explicit environment variables.
- **Safe expansion & atomic profile stores (`profile_store`):** Expands `$VAR` / `${VAR}` references while rejecting command substitution (`$(...)` and backticks), persists per-profile `auth.json` and `models-store.json` with atomic `0600` writes, and redacts secret values in every `Debug` and `Display` representation.
