#!/bin/sh
# Installs the Proofline command-line client.
#
#   curl -fsSL https://proofline.sh/cli | sh
#   curl -fsSL https://proofline.sh/cli | sh -s -- --setup
#
# It downloads its matching release for this machine from proofline.sh over
# HTTPS, checks it against the release's SHA256SUMS, and puts `proofline` in
# ~/.local/bin, or in PROOFLINE_INSTALL_DIR when that is set. PROOFLINE_VERSION
# selects another release.
#
# SHA256SUMS comes from the same origin as the archive, so it catches a damaged
# download but not a replaced release. PROOFLINE_VERIFY_PROVENANCE=1 also has
# `gh attestation verify` check the archive's build provenance: GitHub must have
# signed it for this repository's release workflow, on a GitHub-hosted runner,
# at this version's tag or at main. It needs the GitHub CLI signed in to
# github.com.
#
# Every statement is inside a function and the last line calls it, so a
# download cut short runs nothing.

set -eu

PROOFLINE_CLI=https://proofline.sh/cli
PROOFLINE_INSTALLER_VERSION=0.11.13
PROOFLINE_SETUP_MIN_VERSION=0.1.8
PROOFLINE_SOURCE_REPOSITORY=prooflinedev/cli

say() {
  printf 'proofline install: %s\n' "$*" >&2
}

refuse() {
  say "$*"
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || refuse "this installer needs $1, which is not on PATH"
}

# curl refuses any address that is not HTTPS, a redirect included, and any TLS
# older than 1.2.
fetch() {
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location "$@"
}

# The release target for this machine, one of the four a release publishes.
target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Linux) os=unknown-linux-musl ;;
    Darwin)
      os=apple-darwin
      # A shell under Rosetta reports x86_64 on Apple silicon. The native
      # build is the one to install there.
      if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
        arch=arm64
      fi
      ;;
    *) refuse "no Proofline release is built for $os; set PROOFLINE_TOKEN and call the API, or build https://github.com/prooflinedev/cli from source" ;;
  esac
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) refuse "no Proofline release is built for $arch on $(uname -s)" ;;
  esac
  printf '%s-%s\n' "$arch" "$os"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    refuse "this installer needs sha256sum or shasum to check the download"
  fi
}

# Checks the archive's build provenance with the GitHub CLI. The signing
# certificate names the workflow and the ref it ran at; a release is published
# from its vX.Y.Z tag or by a dispatch on main, so only those two refs pass.
verify_provenance() {
  # The version is already checked to be digits and dots.
  tag=$(printf '%s\n' "v$2" | sed 's/\./\\./g')
  identity="^https://github\\.com/prooflinedev/cli/\\.github/workflows/release\\.yml@refs/(tags/$tag|heads/main)\$"
  gh attestation verify "$1" \
    --hostname github.com \
    --repo "$PROOFLINE_SOURCE_REPOSITORY" \
    --cert-identity-regex "$identity" \
    --deny-self-hosted-runners >&2
}

main() {
  setup=false
  case "${PROOFLINE_VERIFY_PROVENANCE:-}" in
    '' | 0) provenance=false ;;
    1) provenance=true ;;
    *) refuse "PROOFLINE_VERIFY_PROVENANCE must be 1 or 0; nothing was installed" ;;
  esac
  case "$#:$*" in
    0:) ;;
    1:--setup) setup=true ;;
    1:--help)
      say "usage: curl -fsSL https://proofline.sh/cli | sh -s -- [--setup]"
      say "--setup registers MCP in Claude Code, Cursor and Codex, then opens GitHub setup and CLI sign-in; it needs git"
      return
      ;;
    *) refuse "unknown arguments; use --setup for coding-agent installation or --help for usage" ;;
  esac

  # Agent registration runs git to keep agent configuration out of Git working
  # trees. Check before downloading, so a machine without it gets nothing.
  if [ "$setup" = true ] && ! command -v git >/dev/null 2>&1; then
    refuse "coding-agent setup needs git, which is not on PATH; nothing was installed; install Git and rerun this command, or omit --setup to install only the CLI"
  fi
  # Likewise, a provenance check that cannot run downloads nothing.
  if [ "$provenance" = true ] && ! command -v gh >/dev/null 2>&1; then
    refuse "PROOFLINE_VERIFY_PROVENANCE=1 needs the GitHub CLI (gh), which is not on PATH; nothing was installed"
  fi

  need curl
  need tar
  need uname
  need mktemp

  target=$(target)
  if [ -n "${PROOFLINE_VERSION:-}" ]; then
    version=${PROOFLINE_VERSION#v}
  else
    version=$PROOFLINE_INSTALLER_VERSION
  fi
  printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' ||
    refuse "the release version is not a version number: $version"

  directory=${PROOFLINE_INSTALL_DIR:-${HOME:?set HOME or PROOFLINE_INSTALL_DIR}/.local/bin}
  archive=proofline-$target.tar.gz
  release=$PROOFLINE_CLI/download/$version

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  trap 'exit 130' INT TERM

  say "downloading proofline $version for $target"
  fetch --output "$work/$archive" "$release/$archive" ||
    refuse "could not download $release/$archive"
  fetch --output "$work/SHA256SUMS" "$release/SHA256SUMS" ||
    refuse "could not download $release/SHA256SUMS"

  expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$work/SHA256SUMS")
  [ -n "$expected" ] || refuse "SHA256SUMS for $version lists no $archive"
  actual=$(sha256 "$work/$archive")
  [ "$actual" = "$expected" ] ||
    refuse "the download does not match SHA256SUMS ($actual, expected $expected); nothing was installed"
  if [ "$provenance" = true ]; then
    say "checking build provenance of $archive with gh attestation verify"
    verify_provenance "$work/$archive" "$version" ||
      refuse "$archive has no build provenance from $PROOFLINE_SOURCE_REPOSITORY's release workflow for $version; nothing was installed; run 'gh auth login' if gh is not signed in"
  fi

  tar -xzf "$work/$archive" -C "$work" proofline ||
    refuse "$archive does not contain proofline"
  chmod 755 "$work/proofline"
  if [ "$setup" = true ]; then
    "$work/proofline" agent install claude-code --print >/dev/null ||
      refuse "release $version does not support one-command setup; install release $PROOFLINE_SETUP_MIN_VERSION or later"
  fi

  mkdir -p "$directory" || refuse "could not create $directory"
  # Copy beside the destination and rename over it, so a running proofline
  # is never overwritten in place and an interrupted copy leaves the old one.
  cp "$work/proofline" "$directory/.proofline.$$" || refuse "could not write to $directory"
  mv -f "$directory/.proofline.$$" "$directory/proofline"

  say "installed $("$directory/proofline" --version) at $directory/proofline"
  binary=proofline
  case ":${PATH:-}:" in
    *":$directory:"*) ;;
    *)
      binary=$directory/proofline
      say "$directory is not on PATH; add it to run proofline by name"
      # The file the login shell reads when a terminal opens. Terminal on macOS
      # starts Bash as a login shell, which skips ~/.bashrc.
      # The tilde is shown to the reader, not expanded.
      # shellcheck disable=SC2088
      case "${SHELL:-}:$(uname -s)" in
        */zsh:*) profile='~/.zshrc' ;;
        */bash:Darwin) profile='~/.bash_profile' ;;
        */bash:*) profile='~/.bashrc' ;;
        *) profile="your shell's startup file" ;;
      esac
      say "add this line to $profile, and run it here to use proofline in this terminal:"
      say "  export PATH=\"$directory:\$PATH\""
      ;;
  esac
  if [ "$setup" = true ]; then
    for client in claude-code cursor codex; do
      "$directory/proofline" agent install "$client" --yes ||
        refuse "could not configure $client; earlier steps remain installed; fix the reported problem and rerun this command"
    done
    say "opening Proofline setup; sign in with GitHub and install the GitHub App for your team"
    # A shell with no browser, such as a coding agent's on a remote host, still
    # reaches sign-in: the address is printed for the person to open.
    "$directory/proofline" setup ||
      say "no browser opened here; open https://proofline.sh/orgs in a browser to install the GitHub App"
    # On a host with no OS keychain, login names the personal token page
    # instead; rerunning the installer there would fail the same way.
    "$directory/proofline" login --scope reviews:read --scope findings:read --scope guidance:read --scope reviews:request --scope setup:write --scope org:configure ||
      refuse "CLI sign-in did not finish; the CLI and MCP entries remain installed; sign in as proofline's message above says, then run '$directory/proofline setup guide' to continue setup"
    say "signed in; to continue setup in this session, run this and follow what it prints:"
    say "  $directory/proofline setup guide"
    say "a coding agent can follow it from its shell now; restart the agent or reload MCP only to use Proofline's MCP tools"
  else
    say "run '$binary login' to sign in"
  fi
}

main "$@"
