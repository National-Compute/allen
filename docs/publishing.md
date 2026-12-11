# Publishing Allen Crates to crates.io

All 11 crates in this workspace publish to [crates.io](https://crates.io) at matching workspace versions (`workspace.package.version`) under dual `MIT OR Apache-2.0` licensing.

## Prerequisites

1. **Toolchain & targets:** Install the Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) along with `clippy`, `rustfmt`, and the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).
2. **crates.io maintainer access (`tacryt-socryp`):** Ensure the local Cargo environment is authenticated as `tacryt-socryp` (via `cargo login` or an active token configured outside the repository) with `publish-new` and `publish-update` permissions. Never commit or paste credential files or tokens into repository files, logs, or CI definitions.
3. **Clean, tagged release commit on `main`:** Every crates.io release must have an explicit 1:1 correspondence with a Git commit on GitHub. For full-workspace publishes (`--execute` without `--crate`), check out a clean `main` commit, create and push an annotated Git tag `v<X.Y.Z>` pointing to `HEAD`, and create the matching GitHub Release before publishing to crates.io. For single-crate additive publishes (`--crate <name>`), tag and release `<name>-v<X.Y.Z>` (for example `allen-agent-v1.3.0`) on the merged `main` commit instead of moving an existing `v<X.Y.Z>` tag. `scripts/publish-crates.sh --execute` fails closed if the required tag is missing locally, not pushed to `origin`, or points to a different commit than `HEAD`.

## Topological Publish Order

[`scripts/publish-crates.sh`](../scripts/publish-crates.sh) publishes the 11 crates strictly in dependency order and waits for each published crate to appear in the crates.io sparse index (`https://index.crates.io/`) before packing and verifying dependent crates:

1. `allen-types` (Layer 0)
2. `allen-http` (Layer 1)
3. `allen-policy` (Layer 0)
4. `allen-protocol` (Layer 1)
5. `allen-store` (Layer 1)
6. `allen-model` (Layer 2)
7. `allen-store-sqlite` (Layer 1)
8. `allen-credentials` (Layer 2)
9. `allen-runtime` (Layer 3)
10. `allen-harness` (Layer 3b)
11. `allen-agent` (Layer 4)

## Dry-Run Verification

`scripts/publish-crates.sh` defaults to dry-run mode and runs the full boundary, formatting, lint, rustdoc, workspace test, doctest, SQLite, and `cargo publish --workspace --dry-run --locked` checks (failing on any yanked `Cargo.lock` dependency warning):

```sh
bash scripts/publish-crates.sh
```

Optionally include `--verify-owner tacryt-socryp` to check ownership on any crates already live on crates.io, or target one additive crate with `--crate <name>`:

```sh
bash scripts/publish-crates.sh --verify-owner tacryt-socryp
bash scripts/publish-crates.sh --crate allen-agent --verify-owner tacryt-socryp
```

## Executing a Release

Run from a clean, tagged checkout on `main`:

```sh
git checkout main
git pull --ff-only origin main
git tag -a v1.6.0 -m "Allen v1.6.0"
git push origin v1.6.0
gh release create v1.6.0 --verify-tag --title "Allen v1.6.0" --notes "Release notes..."
bash scripts/publish-crates.sh --execute --verify-owner tacryt-socryp
```

For an additive release of one crate at the current workspace version (without touching an already-published `v<X.Y.Z>` tag):

```sh
git checkout main
git pull --ff-only origin main
git tag -a allen-agent-v1.3.0 -m "Release allen-agent 1.3.0"
git push origin allen-agent-v1.3.0
gh release create allen-agent-v1.3.0 --verify-tag --title "allen-agent v1.3.0" --notes "Release notes..."
bash scripts/publish-crates.sh --crate allen-agent --execute --verify-owner tacryt-socryp --wait-rate-limit
```

The script:

- Verifies the working tree is clean (`git status --porcelain` is empty).
- Verifies annotated/remote tag `v<VERSION>` (or `<crate>-v<VERSION>` when `--crate <crate>` is supplied) exists on both the local checkout and `origin`, and matches `HEAD`.
- Runs all preflight checks (`scripts/check-boundaries.sh`, `cargo fmt --all --check`, `cargo clippy`, `RUSTDOCFLAGS="-D warnings" cargo doc`, workspace tests, doctests, `allen-agent` feature checks, and `allen-store-sqlite` default-feature tests).
- Queries `https://crates.io/api/v1/crates/<name>/<version>` so already-published crates are skipped idempotently.
- Publishes unpublished crates via `cargo publish --locked -p <name>`.
- Polls `https://index.crates.io/<prefix>/<name>` and the crates.io API before proceeding to dependent crates.
- Verifies `<login>` appears on `https://crates.io/api/v1/crates/<name>/owners` when `--verify-owner` is passed.

## Resuming After crates.io Burst Rate Limits (HTTP 429)

Brand-new crates on crates.io are subject to a new-crate publish burst limit (typically 5 initial publishes followed by a cooldown window of roughly 10 minutes per additional crate).

When HTTP `429 Too Many Requests` occurs:

- **Default behavior (no `--wait-rate-limit`):** `scripts/publish-crates.sh --execute` stops immediately with exit code `75` and prints the published crates, the ordered remaining crates, and the `Retry-After` timestamp. Once the cooldown passes, re-run the exact same command; already-published crates are skipped automatically:

  ```sh
  bash scripts/publish-crates.sh --execute --verify-owner tacryt-socryp
  ```

- **Automatic waiting:** Pass `--wait-rate-limit` to sleep until `Retry-After` and resume automatically inside one invocation:

  ```sh
  bash scripts/publish-crates.sh --execute --verify-owner tacryt-socryp --wait-rate-limit
  ```

## OIDC Trusted Publishing on crates.io

Once all 11 crates exist under `tacryt-socryp` (for example after initial publication), subsequent releases can avoid long-lived API tokens by configuring [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing):

1. In each crate's settings on crates.io under **Trusted Publishing**, register the GitHub repository (`National-Compute/allen`), workflow filename (for example `release.yml`), and optional deployment environment (`crates-io`).
2. Grant the GitHub Actions release job `permissions: { id-token: write, contents: read }` and authenticate via the official `rust-lang/crates-io-auth-action` (SHA-pinned per [`AGENTS.md`](../AGENTS.md)) before invoking `bash scripts/publish-crates.sh --execute`.
3. Note that first-time publishing of a brand-new crate name requires a maintainer-authenticated publish (unless pre-registered under a supported trusted-publishing flow) before automated OIDC updates run on subsequent versions.

## Post-Publish Verification

Confirm each of the 11 crates is live, properly owned, and building documentation:

```sh
for c in allen-types allen-http allen-policy allen-protocol allen-store \
         allen-model allen-store-sqlite allen-credentials allen-runtime \
         allen-harness allen-agent; do
  cargo owner --list "$c"
  curl -sf -A "allen-release/verify" "https://crates.io/api/v1/crates/$c/1.6.0" >/dev/null
  echo "OK: $c 1.6.0"
done
```

Also verify docs.rs builds once indexed (`https://docs.rs/crate/<name>/1.6.0`), which uses each crate's `[package.metadata.docs.rs]` (`all-features = true`).
