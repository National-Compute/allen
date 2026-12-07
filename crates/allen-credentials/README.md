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

## HTTP Credential Grants (`grants`)

`grants::load_grant_store_from_json` and `grants::load_grant_store_from_file` (expanding `$VAR` / `${VAR}` references while rejecting shell substitution) populate a write-only `allen_http::grants::InMemoryGrantStore` of origin-pinned `CredentialGrant` entries for `allen_http::grants::granted_http_request`. Before reading, `load_grant_store_from_file` rejects symbolic links and non-regular files, verifies `(dev, ino)` continuity and owner-only permissions (`mode & 0o077 == 0`, no setuid/setgid bits, such as `0o600` or `0o400`) on Unix, and enforces a `1 MiB` (`MAX_GRANT_FILE_BYTES`) size cap.

## Verification

```sh
cargo test -p allen-credentials --all-features
```
