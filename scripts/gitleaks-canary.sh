#!/usr/bin/env bash
# Fails unless a Gitleaks configuration reports planted secrets of eight rules
# in every directory of the repository that holds tracked files.
#
#   scripts/gitleaks-canary.sh [config]
set -euo pipefail

repo="$(git rev-parse --show-toplevel)"
config="${1:-${repo}/.gitleaks.toml}"
scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT

git -C "${repo}" ls-files -z > "${scratch}/tracked"

python3 -I - "${config}" "${scratch}/tracked" "${scratch}/plant" <<'PY'
import base64
import os
import re
import secrets
import string
import sys
import tomllib

config_path, tracked_path, plant = sys.argv[1:4]
with open(config_path, "rb") as f:
    config = tomllib.load(f)

known = {"extend": {"useDefault"}, "allowlist": {"paths", "description"}}
errors = []
for key, value in config.items():
    if key not in known or not isinstance(value, dict):
        errors.append(f"key {key}")
        continue
    for sub in value:
        if sub not in known[key]:
            errors.append(f"key {key}.{sub}")
if config.get("extend", {}).get("useDefault") is not True:
    errors.append("[extend] useDefault is not true, so the default rules are off")
if errors:
    sys.exit(f"gitleaks-canary: {config_path} has what this check does not accept: {'; '.join(errors)}")

tracked = [p for p in open(tracked_path, "rb").read().decode().split("\0") if p]
for pattern in config.get("allowlist", {}).get("paths", []):
    try:
        regex = re.compile(pattern)
    except re.error as e:
        sys.exit(f"gitleaks-canary: allowlist path {pattern!r} is not a valid regex ({e})")
    hits = [p for p in tracked if regex.search(p)]
    if hits:
        sys.exit(f"gitleaks-canary: allowlist path {pattern!r} matches {len(hits)} tracked files, such as {hits[0]}")

RANDOM = secrets.SystemRandom()
KEY_LABEL = "PRIVATE" + " KEY"


def mixed(n, digits=string.digits):
    letters, numbers = [], []
    while len(letters) < n:
        letters += RANDOM.sample(string.ascii_uppercase, 26)
    while len(numbers) < n:
        numbers += RANDOM.sample(digits, len(digits))
    return "".join(numbers[i] if i % 2 else letters[i] for i in range(n))


def key_body():
    """600 random bytes in base64. The default configuration's global
    allowlist regex `(?i)^true|false|null$` matches `false` anywhere in a
    finding, so Gitleaks does not report a key whose body contains it (about
    one key in 42,000); such a body is drawn again."""
    while True:
        body = base64.b64encode(secrets.token_bytes(600)).decode()
        if "false" not in body.lower():
            return body


def planted():
    return {
        "github-pat": "GITHUB_TOKEN=ghp_" + mixed(36),
        "aws-access-token": "AWS_ACCESS_KEY_ID=AKIA" + mixed(16, "234567"),
        "slack-bot-token": "SLACK_TOKEN=xoxb-" + "".join(RANDOM.sample(string.digits, 10)) + "55-"
        + "".join(RANDOM.sample(string.digits, 10)) + "66-" + mixed(24),
        "stripe-access-token": "STRIPE_KEY=sk_live_" + mixed(32),
        "generic-api-key": 'api_key = "' + mixed(32) + '"',
        "anthropic-api-key": "ANTHROPIC_API_KEY=sk-ant-api03-" + mixed(93) + "AA",
        "gcp-api-key": "GOOGLE_API_KEY=AIza" + mixed(35),
        "private-key": f"-----BEGIN RSA {KEY_LABEL}-----\n" + key_body() + f"\n-----END RSA {KEY_LABEL}-----",
    }


# Gitleaks' built-in default allowlist skips node_modules directories, so exclude
# vendored reference/agent/node_modules paths from canary planting.
dirs = sorted(
    {
        os.path.dirname(p)
        for p in tracked
        if "node_modules" not in p.split("/")
    }
)
for d in dirs:
    os.makedirs(os.path.join(plant, d), exist_ok=True)
    for rule, text in planted().items():
        with open(os.path.join(plant, d, f"canary-{rule}.env"), "w") as f:
            f.write(text + "\n")
PY

gitleaks dir "${scratch}/plant" --config "${config}" --no-banner --redact \
  --exit-code 0 --report-format json --report-path "${scratch}/report.json" >/dev/null 2>&1

python3 -I - "${scratch}/report.json" "${scratch}/plant" <<'PY'
import json
import os
import sys

report, plant = sys.argv[1:3]
want = set()
for root, _, files in os.walk(plant):
    for name in files:
        want.add((os.path.relpath(os.path.join(root, name), plant), name[len("canary-"):-len(".env")]))
got = set()
for finding in json.load(open(report)):
    got.add((os.path.relpath(os.path.join(plant, finding["File"]), plant), finding["RuleID"]))
missing = sorted(want - got)
if missing:
    shown = "; ".join(f"{rule} in {path}" for path, rule in missing[:5])
    sys.exit(f"gitleaks-canary: the configuration did not report {len(missing)} of {len(want)} planted secrets, such as {shown}")
print(f"gitleaks-canary: the configuration reports all {len(want)} planted secrets")
PY
