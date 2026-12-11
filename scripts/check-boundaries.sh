#!/usr/bin/env bash
set -euo pipefail

# Verifies architectural layer boundaries, #![forbid(unsafe_code)], #![warn(missing_docs)],
# wasm32 pure compilation, and strict cargo tree isolation rules across all 11 crates.

for crate_lib in \
  crates/allen-types/src/lib.rs \
  crates/allen-policy/src/lib.rs \
  crates/allen-protocol/src/lib.rs \
  crates/allen-http/src/lib.rs \
  crates/allen-store/src/lib.rs \
  crates/allen-store-sqlite/src/lib.rs \
  crates/allen-model/src/lib.rs \
  crates/allen-credentials/src/lib.rs \
  crates/allen-runtime/src/lib.rs \
  crates/allen-harness/src/lib.rs \
  crates/allen-agent/src/lib.rs; do
  if ! grep -q '#!\[forbid(unsafe_code)\]' "$crate_lib"; then
    echo "FAIL: missing #![forbid(unsafe_code)] in $crate_lib" >&2
    exit 1
  fi
  if ! grep -q '#!\[warn(missing_docs)\]' "$crate_lib"; then
    echo "FAIL: missing #![warn(missing_docs)] in $crate_lib" >&2
    exit 1
  fi
done

forbid_dep() {
  local pkg="$1"
  local extra_args="$2"
  local forbidden_regex="$3"
  local tree
  # shellcheck disable=SC2086
  tree="$(cargo tree -p "$pkg" $extra_args -e normal --prefix none)"
  if echo "$tree" | grep -Eq "^(${forbidden_regex}) "; then
    echo "FAIL: forbidden normal dependency in $pkg ($extra_args):" >&2
    echo "$tree" | grep -E "^(${forbidden_regex}) " >&2
    exit 1
  fi
}

echo "Checking crate and feature-profile compilation across all 11 Allen crates..."
cargo check --locked --workspace
cargo check --locked -p allen-types --all-features
cargo check --locked -p allen-policy --all-features
cargo check --locked -p allen-protocol --all-features
cargo check --locked -p allen-store --all-features
cargo check --locked -p allen-store-sqlite --features durable
cargo check --locked -p allen-model --no-default-features
cargo check --locked -p allen-model --all-features
cargo check --locked -p allen-credentials --all-features
cargo check --locked -p allen-runtime --all-features
cargo check --locked -p allen-harness --all-features
cargo check --locked -p allen-agent --no-default-features
cargo check --locked -p allen-agent
cargo check --locked -p allen-agent --all-features

if rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
  echo "Checking wasm32-unknown-unknown compilation for Layer 0, protocol, and allen-model..."
  cargo check --locked -p allen-types --target wasm32-unknown-unknown
  cargo check --locked -p allen-policy --target wasm32-unknown-unknown
  cargo check --locked -p allen-protocol --target wasm32-unknown-unknown
  cargo check --locked -p allen-protocol --all-features --target wasm32-unknown-unknown
  cargo check --locked -p allen-model --no-default-features --target wasm32-unknown-unknown
fi

echo "Checking layer dependency isolation..."
forbid_dep allen-types "" "tokio|sqlx|rustls|allen-policy|allen-protocol|allen-http|allen-store|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-policy "" "tokio|sqlx|rustls|allen-protocol|allen-http|allen-store|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-protocol "" "tokio|sqlx|sqlx-sqlite|libsqlite3-sys|rusqlite|hyper|rustls|allen-policy|allen-http|allen-store|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-protocol "--all-features" "tokio|sqlx|sqlx-sqlite|libsqlite3-sys|rusqlite|hyper|rustls|allen-policy|allen-http|allen-store|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-http "" "sqlx|allen-policy|allen-protocol|allen-store|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-store "" "sqlx|allen-policy|allen-protocol|allen-http|allen-store-sqlite|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-store-sqlite "" "allen-policy|allen-protocol|allen-http|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-store-sqlite "--all-features" "allen-http|allen-model|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-model "--no-default-features" "tokio|sqlx|rustls|allen-policy|allen-protocol|allen-http|allen-store|allen-store-sqlite|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-model "--all-features" "sqlx|allen-policy|allen-protocol|allen-store|allen-store-sqlite|allen-credentials|allen-runtime|allen-harness"
forbid_dep allen-credentials "" "sqlx|allen-policy|allen-protocol|allen-store|allen-store-sqlite|allen-runtime|allen-harness"
forbid_dep allen-runtime "--all-features" "sqlx|sqlx-sqlite|libsqlite3-sys|allen-protocol|allen-credentials|allen-harness"
forbid_dep allen-harness "--all-features" "sqlx|sqlx-sqlite|libsqlite3-sys"
forbid_dep allen-agent "" "allen-store-sqlite|sqlx|sqlx-sqlite|libsqlite3-sys|rusqlite|clap|tracing-subscriber|tracing-tracy"
forbid_dep allen-agent "--no-default-features" "allen-store-sqlite|sqlx|sqlx-sqlite|libsqlite3-sys|rusqlite|clap|tracing-subscriber|tracing-tracy"

echo "Checking workspace manifests for private git or out-of-workspace path dependencies..."
if grep -En '(^|[[:space:]])git[[:space:]]*=' Cargo.toml crates/*/Cargo.toml; then
  echo "FAIL: workspace manifests must not declare git dependencies" >&2
  exit 1
fi
if grep -En 'path[[:space:]]*=[[:space:]]*"(\.\./\.\.|/)' crates/*/Cargo.toml; then
  echo "FAIL: crate manifests must not reference paths outside crates/" >&2
  exit 1
fi

echo "Checking public sources and docs for unlisted allen-* crate references..."
allowed_allen_tokens='^(allen-(types|policy|store|store-sqlite|http|protocol|model|credentials|runtime|harness|agent|bench|banner|architecture|agent-v1|agent-service|chat-upload-v1|release|profile|harness-example)|allen-[a-z0-9-]+-)$'
unlisted_hits="$(
  grep -rnEo 'allen-[a-z0-9-]+' \
    crates/*/src crates/*/examples crates/*/tests crates/*/README.md \
    docs README.md AGENTS.md 2>/dev/null \
  | awk -F: -v pat="$allowed_allen_tokens" '$3 !~ pat { print $1 ":" $2 ": " $3 }' \
  || true
)"
if [ -n "$unlisted_hits" ]; then
  echo "FAIL: unlisted allen-* reference found in public sources or docs:" >&2
  echo "$unlisted_hits" >&2
  exit 1
fi

echo "OK: all 11 Allen crates satisfy layer isolation, #![forbid(unsafe_code)], #![warn(missing_docs)], and public boundary checks"
