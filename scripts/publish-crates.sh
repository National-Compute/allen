#!/usr/bin/env bash
set -euo pipefail

# Preflight verification and resumable topological publisher for Allen workspace crates.
# Defaults to dry-run (`cargo publish ... --dry-run --locked`). Pass `--execute`
# to publish crates in topological order using Cargo's existing local authentication.
# Pass `--crate <name>` for single-crate additive publishing verified against `<name>-v<VERSION>`.

CRATES=(
  allen-types
  allen-http
  allen-policy
  allen-protocol
  allen-store
  allen-model
  allen-store-sqlite
  allen-credentials
  allen-runtime
  allen-harness
  allen-agent
)

EXECUTE=0
VERIFY_OWNER=""
WAIT_RATE_LIMIT=0
SINGLE_CRATE=""

usage() {
  cat <<'EOF'
Usage: scripts/publish-crates.sh [OPTIONS]

Verify workspace gates and publish Allen crates in topological order.
Runs in dry-run mode unless --execute is explicitly supplied.

Options:
  --crate <name>           Target one workspace crate for additive release (`<name>-v<VERSION>`)
  --execute                Publish unpublished crates to crates.io in topological order
  --verify-owner <login>   Verify <login> is listed as a crate owner on crates.io
  --wait-rate-limit        Sleep until Retry-After and retry when crates.io returns HTTP 429
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --crate)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --crate requires a workspace crate name" >&2
        exit 2
      fi
      SINGLE_CRATE="$2"
      shift 2
      ;;
    --crate=*)
      SINGLE_CRATE="${1#--crate=}"
      if [[ -z "${SINGLE_CRATE}" ]]; then
        echo "error: --crate requires a workspace crate name" >&2
        exit 2
      fi
      shift
      ;;
    --execute)
      EXECUTE=1
      shift
      ;;
    --verify-owner)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --verify-owner requires a crates.io login argument" >&2
        exit 2
      fi
      VERIFY_OWNER="$2"
      shift 2
      ;;
    --verify-owner=*)
      VERIFY_OWNER="${1#--verify-owner=}"
      if [[ -z "${VERIFY_OWNER}" ]]; then
        echo "error: --verify-owner requires a crates.io login argument" >&2
        exit 2
      fi
      shift
      ;;
    --wait-rate-limit)
      WAIT_RATE_LIMIT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "${REPO_ROOT}"

VERSION="$(python3 -I - "${SINGLE_CRATE}" <<'PY'
import sys
import tomllib

single_crate = sys.argv[1].strip() if len(sys.argv) > 1 else ""
with open("Cargo.toml", "rb") as f:
    data = tomllib.load(f)

ws_version = data.get("workspace", {}).get("package", {}).get("version")
if not ws_version:
    raise SystemExit("error: workspace.package.version is missing in Cargo.toml")

if single_crate:
    crate_toml = f"crates/{single_crate}/Cargo.toml"
    with open(crate_toml, "rb") as f:
        crate_data = tomllib.load(f)
    pkg_version = crate_data.get("package", {}).get("version")
    if isinstance(pkg_version, str):
        print(pkg_version)
    else:
        print(ws_version)
else:
    print(ws_version)
PY
)"

USER_AGENT="allen-release/${VERSION}"
SCRATCH_DIR="$(mktemp -d)"
trap 'rm -rf "${SCRATCH_DIR}"' EXIT

sparse_index_relpath() {
  python3 -I - "$1" <<'PY'
import sys

name = sys.argv[1].lower()
n = len(name)
if n == 1:
    print(f"1/{name}")
elif n == 2:
    print(f"2/{name}")
elif n == 3:
    print(f"3/{name[0]}/{name}")
else:
    print(f"{name[0:2]}/{name[2:4]}/{name}")
PY
}

crate_version_http_code() {
  local crate="$1"
  curl -sS -o /dev/null -w "%{http_code}" -A "${USER_AGENT}" \
    "https://crates.io/api/v1/crates/${crate}/${VERSION}" || echo "000"
}

wait_for_sparse_index() {
  local crate="$1"
  local relpath
  relpath="$(sparse_index_relpath "${crate}")"
  local url="https://index.crates.io/${relpath}"
  local attempt=1
  local max_attempts=40

  echo "Waiting for ${crate} ${VERSION} in crates.io sparse index (${url})..."
  while [[ ${attempt} -le ${max_attempts} ]]; do
    local index_file="${SCRATCH_DIR}/${crate}.index"
    if curl -fsSL -A "${USER_AGENT}" "${url}" -o "${index_file}" 2>/dev/null; then
      if python3 -I - "${index_file}" "${VERSION}" <<'PY'
import json
import sys

path, target_version = sys.argv[1:3]
with open(path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.get("vers") == target_version and not rec.get("yanked", False):
            sys.exit(0)
sys.exit(1)
PY
      then
        echo "Confirmed ${crate} ${VERSION} is visible in sparse index."
        return 0
      fi
    fi
    sleep 3
    attempt=$((attempt + 1))
  done

  echo "error: timed out waiting for ${crate} ${VERSION} in crates.io sparse index (${url})" >&2
  return 1
}

wait_for_crates_api() {
  local crate="$1"
  local attempt=1
  local max_attempts=20
  while [[ ${attempt} -le ${max_attempts} ]]; do
    local code
    code="$(crate_version_http_code "${crate}")"
    if [[ "${code}" == "200" ]]; then
      return 0
    fi
    sleep 2
    attempt=$((attempt + 1))
  done
  echo "error: ${crate} ${VERSION} did not return HTTP 200 from crates.io API" >&2
  return 1
}

verify_crate_owner() {
  local crate="$1"
  local expected="$2"
  local owners_json="${SCRATCH_DIR}/${crate}.owners.json"

  if ! curl -fsSL -A "${USER_AGENT}" \
    "https://crates.io/api/v1/crates/${crate}/owners" -o "${owners_json}"; then
    echo "error: failed to fetch owners for ${crate} from crates.io API" >&2
    return 1
  fi

  if ! python3 -I - "${owners_json}" "${expected}" "${crate}" <<'PY'
import json
import sys

path, expected, crate = sys.argv[1:4]
data = json.load(open(path, "r", encoding="utf-8"))
logins = [u.get("login") for u in data.get("users", []) if u.get("login")]
if expected not in logins:
    raise SystemExit(
        f"error: expected owner {expected!r} not found for {crate}; found {logins!r}"
    )
print(f"Verified owner {expected!r} on {crate} (owners: {', '.join(logins)}).")
PY
  then
    return 1
  fi
}

parse_rate_limit_info() {
  local log_file="$1"
  python3 -I - "${log_file}" <<'PY'
import datetime as dt
import email.utils
import re
import sys

text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()

is_rate_limit = bool(
    re.search(r"(429\s+Too\s+Many\s+Requests|Too\s+many\s+requests|Please\s+try\s+again\s+after)", text, re.I)
)
if not is_rate_limit:
    print("IS_RATE_LIMIT=0")
    sys.exit(0)

retry_raw = ""
wait_seconds = 615

m_after = re.search(r"Please try again after\s+([^\r\n]+)", text, re.I)
if m_after:
    retry_raw = m_after.group(1).strip().rstrip(".)] ")
    parsed = None
    try:
        parsed = email.utils.parsedate_to_datetime(retry_raw)
    except Exception:
        parsed = None
    if parsed is None:
        try:
            iso = retry_raw.replace("Z", "+00:00")
            parsed = dt.datetime.fromisoformat(iso)
        except Exception:
            parsed = None
    if parsed is not None:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        now = dt.datetime.now(dt.timezone.utc)
        delta = int((parsed - now).total_seconds()) + 5
        wait_seconds = max(delta, 15)
else:
    m_hdr = re.search(r"retry-after\s*:\s*(\d+)", text, re.I)
    if m_hdr:
        retry_raw = f"{m_hdr.group(1)}s"
        wait_seconds = max(int(m_hdr.group(1)) + 5, 15)

print("IS_RATE_LIMIT=1")
print(f"RETRY_AFTER_RAW={retry_raw}")
print(f"WAIT_SECONDS={wait_seconds}")
PY
}

if [[ -n "${SINGLE_CRATE}" ]]; then
  found_single=0
  for c in "${CRATES[@]}"; do
    if [[ "${c}" == "${SINGLE_CRATE}" ]]; then
      found_single=1
      break
    fi
  done
  if [[ "${found_single}" -eq 0 ]]; then
    echo "error: unknown workspace crate '${SINGLE_CRATE}' (expected one of: ${CRATES[*]})" >&2
    exit 2
  fi
  TARGET_CRATES=("${SINGLE_CRATE}")
  EXPECTED_TAG="${SINGLE_CRATE}-v${VERSION}"
else
  TARGET_CRATES=("${CRATES[@]}")
  EXPECTED_TAG="v${VERSION}"
fi

run_preflight_checks() {
  echo "Running preflight verification checks for Allen ${VERSION}..."
  bash scripts/check-boundaries.sh
  cargo fmt --all --check
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
  cargo clippy --locked -p allen-agent --no-default-features --all-targets -- -D warnings
  RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features
  RUSTDOCFLAGS="-D warnings" cargo doc --locked -p allen-agent --no-deps --no-default-features
  cargo test --locked --workspace --all-features
  cargo test --locked --workspace --doc --all-features
  cargo test --locked -p allen-store-sqlite
  cargo test --locked -p allen-agent --no-default-features
  cargo test --locked -p allen-agent
  cargo test --locked -p allen-agent --doc --no-default-features
}

if [[ "${EXECUTE}" -eq 1 ]]; then
  if [[ -n "$(git status --porcelain)" ]]; then
    echo "error: working tree is not clean; commit or stash changes before --execute" >&2
    exit 1
  fi

  head_commit="$(git rev-parse HEAD)"
  tag_ref="refs/tags/${EXPECTED_TAG}"
  tag_commit="$(git rev-parse -q --verify "${tag_ref}^{commit}" || true)"
  if [[ -z "${tag_commit}" ]]; then
    echo "error: release tag ${EXPECTED_TAG} does not exist locally." >&2
    echo "Run on merged main: git tag -a \"${EXPECTED_TAG}\" -m \"Release ${EXPECTED_TAG}\" && git push origin \"${EXPECTED_TAG}\"" >&2
    exit 1
  fi
  if [[ "${tag_commit}" != "${head_commit}" ]]; then
    echo "error: release tag ${EXPECTED_TAG} points to ${tag_commit}, but HEAD is ${head_commit}." >&2
    exit 1
  fi

  remote_tag_commit="$(git ls-remote --tags origin "${tag_ref}^{}" | awk 'NR==1 {print $1}')"
  if [[ -z "${remote_tag_commit}" ]]; then
    remote_tag_commit="$(git ls-remote --tags origin "${tag_ref}" | awk 'NR==1 {print $1}')"
  fi
  if [[ -z "${remote_tag_commit}" ]]; then
    echo "error: release tag ${EXPECTED_TAG} has not been pushed to origin." >&2
    echo "Run: git push origin \"${EXPECTED_TAG}\"" >&2
    exit 1
  fi
  if [[ "${remote_tag_commit}" != "${head_commit}" ]]; then
    echo "error: origin tag ${EXPECTED_TAG} points to ${remote_tag_commit}, expected HEAD ${head_commit}." >&2
    exit 1
  fi
fi

run_preflight_checks

if [[ "${EXECUTE}" -eq 0 ]]; then
  dry_run_log="${SCRATCH_DIR}/dry-run.log"
  if [[ -n "${SINGLE_CRATE}" ]]; then
    echo "Running dry-run publish check for ${SINGLE_CRATE}..."
    cargo publish --locked -p "${SINGLE_CRATE}" --dry-run 2>&1 | tee "${dry_run_log}"
  else
    echo "Running workspace dry-run publish check..."
    cargo publish --workspace --dry-run --locked 2>&1 | tee "${dry_run_log}"
  fi
  if grep -qiE 'warning: package `[^`]+` in Cargo\.lock is yanked' "${dry_run_log}"; then
    echo "error: yanked package warning detected during cargo publish --dry-run" >&2
    exit 1
  fi

  if [[ -n "${VERIFY_OWNER}" ]]; then
    for crate in "${TARGET_CRATES[@]}"; do
      code="$(crate_version_http_code "${crate}")"
      if [[ "${code}" == "200" ]]; then
        verify_crate_owner "${crate}" "${VERIFY_OWNER}"
      elif [[ "${code}" == "404" ]]; then
        echo "dry-run: ${crate} ${VERSION} is not yet published on crates.io (skipping owner check)."
      else
        echo "error: unexpected HTTP ${code} checking ${crate} ${VERSION} on crates.io" >&2
        exit 1
      fi
    done
  fi

  echo "OK: dry-run verification succeeded for ${#TARGET_CRATES[@]} Allen crate(s) (${VERSION})."
  exit 0
fi

published_crates=()
total="${#TARGET_CRATES[@]}"

for idx in "${!TARGET_CRATES[@]}"; do
  crate="${TARGET_CRATES[$idx]}"
  step=$((idx + 1))
  echo ""
  echo "=== [${step}/${total}] ${crate} ${VERSION} ==="

  code="$(crate_version_http_code "${crate}")"
  if [[ "${code}" == "200" ]]; then
    echo "Skipping ${crate} ${VERSION}: already published on crates.io."
    wait_for_sparse_index "${crate}"
    if [[ -n "${VERIFY_OWNER}" ]]; then
      verify_crate_owner "${crate}" "${VERIFY_OWNER}"
    fi
    published_crates+=("${crate}")
    continue
  elif [[ "${code}" != "404" ]]; then
    echo "error: unexpected HTTP ${code} querying crates.io API for ${crate} ${VERSION}" >&2
    exit 1
  fi

  while true; do
    publish_log="${SCRATCH_DIR}/${crate}.publish.log"
    set +e
    cargo publish --locked -p "${crate}" 2>&1 | tee "${publish_log}"
    publish_status=${PIPESTATUS[0]}
    set -e

    if [[ "${publish_status}" -eq 0 ]]; then
      wait_for_sparse_index "${crate}"
      wait_for_crates_api "${crate}"
      if [[ -n "${VERIFY_OWNER}" ]]; then
        verify_crate_owner "${crate}" "${VERIFY_OWNER}"
      fi
      published_crates+=("${crate}")
      break
    fi

    # Handle race where upload completed concurrently or prior partial attempt succeeded.
    if grep -qiE 'already uploaded|already exists on crates\.io index' "${publish_log}"; then
      post_code="$(crate_version_http_code "${crate}")"
      if [[ "${post_code}" == "200" ]]; then
        echo "${crate} ${VERSION} is already present on crates.io; continuing."
        wait_for_sparse_index "${crate}"
        if [[ -n "${VERIFY_OWNER}" ]]; then
          verify_crate_owner "${crate}" "${VERIFY_OWNER}"
        fi
        published_crates+=("${crate}")
        break
      fi
    fi

    IS_RATE_LIMIT=0
    RETRY_AFTER_RAW=""
    WAIT_SECONDS=615
    while IFS='=' read -r k v; do
      case "${k}" in
        IS_RATE_LIMIT) IS_RATE_LIMIT="${v}" ;;
        RETRY_AFTER_RAW) RETRY_AFTER_RAW="${v}" ;;
        WAIT_SECONDS) WAIT_SECONDS="${v}" ;;
      esac
    done < <(parse_rate_limit_info "${publish_log}")

    if [[ "${IS_RATE_LIMIT}" -eq 1 ]]; then
      remaining=("${TARGET_CRATES[@]:idx}")
      echo "" >&2
      echo "RATE_LIMITED: crates.io returned HTTP 429 while publishing ${crate} ${VERSION}." >&2
      if [[ ${#published_crates[@]} -gt 0 ]]; then
        echo "Published so far (${#published_crates[@]}/${total}): ${published_crates[*]}" >&2
      else
        echo "Published so far (0/${total}): none" >&2
      fi
      echo "Remaining in topological order (${#remaining[@]}): ${remaining[*]}" >&2
      if [[ -n "${RETRY_AFTER_RAW}" ]]; then
        echo "Retry-After: ${RETRY_AFTER_RAW} (~${WAIT_SECONDS}s)" >&2
      else
        echo "Retry-After: unavailable (~${WAIT_SECONDS}s fallback)" >&2
      fi

      if [[ "${WAIT_RATE_LIMIT}" -eq 1 ]]; then
        echo "Sleeping ${WAIT_SECONDS}s before retrying ${crate}..." >&2
        sleep "${WAIT_SECONDS}"
        continue
      fi

      echo "Re-run 'bash scripts/publish-crates.sh --execute' after Retry-After to resume." >&2
      exit 75
    fi

    remaining=("${TARGET_CRATES[@]:idx}")
    echo "error: cargo publish failed for ${crate} ${VERSION} (exit ${publish_status})." >&2
    echo "Remaining crates: ${remaining[*]}" >&2
    exit "${publish_status}"
  done
done

echo ""
echo "OK: published and verified ${#TARGET_CRATES[@]} Allen crate(s) at version ${VERSION}."
