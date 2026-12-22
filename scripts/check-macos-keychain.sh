#!/usr/bin/env bash
# Run from the CLI root on a Mac. This uses a disposable keychain and fake data.
set -euo pipefail
[[ "$(uname -s)" == Darwin ]]
scratch=$(mktemp -d)
keychain="$scratch/fixture.keychain-db"
cleanup() {
  if [[ -f "$keychain" ]]; then security delete-keychain "$keychain" || true; fi
  rm -rf "$scratch"
}
trap cleanup EXIT
cargo test --locked --lib --no-run --message-format=json >"$scratch/build.jsonl"
test_binary=$(
  python3 - "$scratch/build.jsonl" <<'PY'
import json
from pathlib import Path
import sys

artifacts = map(json.loads, Path(sys.argv[1]).read_text().splitlines())
print(next(event["executable"] for event in artifacts
           if event["reason"] == "compiler-artifact" and event["profile"]["test"]
           and event.get("executable")))
PY
)
cp "$test_binary" "$scratch/proofline"
cp "$test_binary" "$scratch/unrelated"
codesign --force --sign - --identifier proofline "$scratch/proofline"
# Give the second ad-hoc identity a different CDHash but the same identifier.
codesign --force --sign - --identifier proofline --options runtime "$scratch/unrelated"
test_name=credentials::macos::tests::disposable_keychain_acl
"$scratch/proofline" --list --exact "$test_name" | grep -Fx "$test_name: test"

password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
account='https://keychain-fixture.invalid#sign-ins'
fixture='{"device":{"token":"disposable","organization_id":"00000000-0000-0000-0000-000000000001"}}'
seed() {
  security add-generic-password -s proofline -a "$account" -w "$fixture" -T "$1" "$keychain"
}
check() {
  PROOFLINE_FIXTURE_KEYCHAIN="$keychain" PROOFLINE_FIXTURE_CASE="$1" \
    "$scratch/$2" --exact "$test_name"
}

seed "$scratch/unrelated"
check refuse proofline
security delete-generic-password -s proofline -a "$account" "$keychain"
# Giving the migration executable access to this fake legacy item models approval.
seed "$scratch/proofline"
check migrate proofline
check unrelated unrelated
