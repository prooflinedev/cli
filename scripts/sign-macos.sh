#!/usr/bin/env bash
# Sign a single bare Mach-O, then submit those exact bytes to the notary.
set -euo pipefail

target="${1:?Darwin target required}"
case "$target" in
  aarch64-apple-darwin | x86_64-apple-darwin) ;;
  *)
    printf 'Unsupported signing target: %s\n' "$target" >&2
    exit 1
    ;;
esac
[[ "$(uname -s)" == Darwin ]]
binary="target/$target/release/proofline"
test -x "$binary"

: "${PROOFLINE_MACOS_TEAM_ID:?set the Apple team ID}"
: "${MACOS_DEVELOPER_ID_P12:?set the base64 Developer ID identity}"
: "${MACOS_DEVELOPER_ID_P12_PASSWORD:?set the identity export password}"
: "${MACOS_NOTARY_KEY:?set the App Store Connect team private key}"
: "${MACOS_NOTARY_KEY_ID:?set the notary key ID}"
: "${MACOS_NOTARY_ISSUER_ID:?set the notary issuer ID}"
[[ "$PROOFLINE_MACOS_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]

umask 077
scratch=$(mktemp -d)
keychain="$scratch/signing.keychain-db"
cleanup() {
  if [[ -f "$keychain" ]]; then security delete-keychain "$keychain" || true; fi
  rm -rf "$scratch"
}
trap cleanup EXIT
password=$(openssl rand -hex 32)
printf '%s' "$MACOS_DEVELOPER_ID_P12" | openssl base64 -d -A >"$scratch/identity.p12"
printf '%s\n' "$MACOS_NOTARY_KEY" >"$scratch/notary.p8"
unset MACOS_DEVELOPER_ID_P12 MACOS_NOTARY_KEY

security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$scratch/identity.p12" -k "$keychain" -f pkcs12 \
  -P "$MACOS_DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign
unset MACOS_DEVELOPER_ID_P12_PASSWORD
rm "$scratch/identity.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain"
identity=$(security find-identity -v -p codesigning "$keychain" |
  awk '/"Developer ID Application: / { print $2 }')
[[ "$identity" =~ ^[A-F0-9]{40}$ ]]

read -r requirement <scripts/developer-id.requirement
requirement=${requirement/@TEAM_ID@/$PROOFLINE_MACOS_TEAM_ID}
codesign --force --keychain "$keychain" --sign "$identity" --identifier proofline \
  --options runtime --timestamp --requirements "=designated => $requirement" "$binary"
codesign --verify --strict --test-requirement "=$requirement" "$binary"

# The published tarball still contains just the executable. Bare tools cannot
# carry a stapled ticket. Gatekeeper can retrieve the ticket Apple publishes.
ditto -c -k "$binary" "$scratch/proofline.zip"
xcrun notarytool submit "$scratch/proofline.zip" --wait --timeout 20m --output-format json \
  --key "$scratch/notary.p8" --key-id "$MACOS_NOTARY_KEY_ID" --issuer "$MACOS_NOTARY_ISSUER_ID" \
  >"$scratch/result.json"
python3 - "$scratch/result.json" <<'PY'
import json
from pathlib import Path
import sys

result = json.loads(Path(sys.argv[1]).read_text())
print(f"Notary submission {result['id']}: {result['status']}")
if result["status"] != "Accepted":
    raise SystemExit("Apple did not accept the archive for notarization")
PY
