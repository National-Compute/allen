# `allen-credentials`

Workstation and per-organization layered credential resolution implementing `allen_model::provider::CredentialProvider`.

- **Boundary:** `#![forbid(unsafe_code)]`; intentionally separated from `allen-model` so headless containers and cloud workers never link local credential files or OAuth refresh helpers.
- **Specification:** [Allen Open Agent Infrastructure Standard](https://github.com/National-Compute/allen/blob/main/docs/standard/README.md)
- **License:** `MIT OR Apache-2.0` ([Apache-2.0](https://github.com/National-Compute/allen/blob/main/LICENSE-APACHE), [MIT](https://github.com/National-Compute/allen/blob/main/LICENSE-MIT))

## Resolution Order (`LayeredCredentialProvider`)

1. Explicit in-memory runtime overrides.
2. OAuth tokens with automatic expiry-skew refresh via `OAuthRefresher`.
3. Optional per-organization `0600` JSON credentials file.
4. Optional fallback credentials file.
5. Process / Doppler environment variables (`default_env_vars`).

`resolve_config_value` expands `$VAR` / `${VAR}` references while rejecting shell command substitution (`$(...)` and backticks). All secret values are redacted in `Debug` output and errors.

## Verification

```sh
cargo test -p allen-credentials --all-features
```
