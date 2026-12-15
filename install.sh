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
# Every statement is inside a function and the last line calls it, so a
# download cut short runs nothing.

set -eu

PROOFLINE_CLI=https://proofline.sh/cli
PROOFLINE_INSTALLER_VERSION=0.42.13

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
    # Git Bash, MSYS2 and Cygwin on Windows. The release's Windows archive is
    # installed by hand, so name the guide instead of downloading.
    MINGW* | MSYS* | CYGWIN*)
      case "$arch" in
        x86_64 | amd64) refuse "this is Windows ($os), which this installer does not install; nothing was downloaded; install proofline-x86_64-pc-windows-msvc.tar.gz and check it against SHA256SUMS as https://proofline.sh/docs/cli/#windows shows" ;;
        *) refuse "no Proofline release is built for $arch on Windows; the Windows release is x86_64 only" ;;
      esac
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

# Quote one shell word for the person or agent that copies a printed command.
shell_word() {
  word=$1
  printf "'"
  while [ "${word#*\'}" != "$word" ]; do
    printf "%s'\\\\''" "${word%%\'*}"
    word=${word#*\'}
  done
  printf "%s'" "$word"
}

main() {
  setup=false
  case "${1:-}" in
    --setup)
      setup=true
      shift
      # Keep the optional target in "$@" for init. The public --setup has
      # no arguments left after the shift.
      case $# in
        0) ;;
        2 | 4)
          if [ "$1" != --org ] || [ -z "$2" ]; then
            refuse "--setup expects --org ID"
          fi
          if [ "$#" -eq 4 ]; then
            if [ "$3" != --organization ] || [ -z "$4" ]; then
              refuse "--org ID expects --organization github/LOGIN or gitlab/GROUP_PATH"
            fi
          fi
          ;;
        *) refuse "--setup takes [--org ID [--organization github/LOGIN|gitlab/GROUP_PATH]]" ;;
      esac
      ;;
    --help)
      [ "$#" -eq 1 ] || refuse "--help takes no arguments"
      say "usage: curl -fsSL https://proofline.sh/cli | sh -s -- [--setup [--org ID [--organization github/LOGIN|gitlab/GROUP_PATH]]]"
      say "--setup registers MCP in whichever of Claude Code, Cursor and Codex this machine has, then runs proofline init to sign in and install the GitHub App; it needs git"
      return
      ;;
    *) [ "$#" -eq 0 ] || refuse "unknown argument '$1'; use --setup or --help" ;;
  esac

  # Agent registration runs git to keep agent configuration out of Git working
  # trees. Check before downloading, so a machine without it gets nothing.
  if [ "$setup" = true ] && ! command -v git >/dev/null 2>&1; then
    refuse "coding-agent setup needs git, which is not on PATH; nothing was installed; install Git and rerun this command, or omit --setup to install only the CLI"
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

  tar -xzf "$work/$archive" -C "$work" proofline ||
    refuse "$archive does not contain proofline"
  chmod 755 "$work/proofline"
  if [ "$setup" = true ]; then
    { "$work/proofline" agent install claude-code --print >/dev/null &&
      "$work/proofline" init --help >/dev/null; } ||
      refuse "release $version does not support one-command setup, which needs proofline init; install the latest release"
    # Releases before --if-present write every agent's configuration and
    # print each preview; they keep the verbose loop below.
    concise=false
    if "$work/proofline" agent install claude-code --help 2>/dev/null | grep -q -- --if-present; then
      concise=true
    fi
  fi

  mkdir -p "$directory" || refuse "could not create $directory"
  # Copy beside the destination and rename over it, so a running proofline
  # is never overwritten in place and an interrupted copy leaves the old one.
  cp "$work/proofline" "$directory/.proofline.$$" || refuse "could not write to $directory"
  mv -f "$directory/.proofline.$$" "$directory/proofline"

  say "installed $("$directory/proofline" --version) at $directory/proofline"
  binary=proofline
  resolved=$(command -v proofline || :)
  if [ "$resolved" != "$directory/proofline" ]; then
    binary=$(shell_word "$directory/proofline")
    case ":${PATH:-}:" in
      *":$directory:"*)
        path_issue="an earlier proofline shadows the installed CLI in this shell"
        say "$resolved comes before the installed CLI on PATH; put the install directory first on PATH to use the downloaded proofline by name"
        ;;
      *)
        path_issue="proofline is not on PATH in this shell"
        say "$directory is not on PATH; add it to run proofline by name"
        ;;
    esac
    # Terminal on macOS starts Bash as a login shell, which skips ~/.bashrc.
    # The tilde is shown to the reader, not expanded.
    # shellcheck disable=SC2088
    case "${SHELL:-}:$(uname -s)" in
      */zsh:*) profile='~/.zshrc' ;;
      */bash:Darwin) profile='~/.bash_profile' ;;
      */bash:*) profile='~/.bashrc' ;;
      *) profile="your shell's startup file" ;;
    esac
    say "add this line to $profile, and run it here to use proofline in this terminal:"
    say "  export PATH=$(shell_word "$directory"):\"\$PATH\""
  fi
  if [ "$setup" = true ]; then
    # Setup from the shell needs no MCP entry, so an agent whose configuration
    # proofline will not write is skipped rather than stopping sign-in. An
    # agent this machine does not have is left alone.
    absent=
    skipped=
    configured=false
    for client in claude-code cursor codex; do
      if [ "$concise" = true ]; then
        # The quiet install prints one line when it writes or finds an entry
        # and nothing when the agent is absent.
        if result=$(PROOFLINE_NO_UPDATE_CHECK=1 "$directory/proofline" agent install "$client" --yes --if-present --quiet 2>&1); then
          if [ -n "$result" ]; then
            configured=true
            say "$client: $result"
          else
            absent="$absent $client"
          fi
          continue
        fi
        [ -z "$result" ] || printf '%s\n' "$result" >&2
      elif "$directory/proofline" agent install "$client" --yes; then
        configured=true
        continue
      fi
      skipped="$skipped $client"
      say "skipped $client; to add its MCP entry yourself, run this and follow what it prints:"
      say "  $binary agent install $client --print"
    done
    [ -z "$absent" ] || say "not found on this machine, so not configured:$absent"
    # init signs in, prints the GitHub App install address and waits for the
    # installation, then prints the setup brief. On a host with no OS keychain
    # it names the browser setup page instead; rerunning the installer there
    # would fail the same way.
    say "running proofline init: approve the sign-in and install the GitHub App"
    status=0
    "$directory/proofline" init "$@" || status=$?
    case "$status" in
      0)
        # Restart advice only helps an agent that now has an entry; with every
        # agent absent or refused, the lines above already say what happened.
        if [ "$configured" = true ]; then
          say "init finished; restart your coding agent or reload MCP to use Proofline's tools"
        else
          say "init finished"
        fi
        if [ "$binary" != proofline ]; then
          say "$path_issue; run the export PATH line above, or use the full path:"
          # Name the organization init set up; --organization only selects
          # the sign-in, so status takes --org alone.
          if [ "${1:-}" = --org ]; then
            say "  $binary --org $(shell_word "$2") setup status"
          else
            say "  $binary setup status"
          fi
        fi
        ;;
      2) say "the GitHub App installation was not recorded in time; finish it as init said, then run:" ;;
      3) say "CLI sign-in did not finish; sign in as init said, then run:" ;;
      4) say "Proofline could not be reached; run this to continue:" ;;
      *) say "proofline init failed; fix the reported problem, then run:" ;;
    esac
    if [ "$status" -ne 0 ]; then
      retry="$(shell_word "$directory/proofline") init"
      for argument in "$@"; do
        retry="$retry $(shell_word "$argument")"
      done
      say "  $retry"
    fi
    # The skipped agents are named last on every outcome, so nothing buries them.
    [ -z "$skipped" ] ||
      say "no MCP entry was written for:$skipped; see the reason above for each"
    return "$status"
  elif [ "$binary" = proofline ]; then
    say "run '$binary init' to sign in and start setup; '$binary login' only signs in"
  else
    say "use this command to sign in and start setup."
    say "  $binary init"
    say "$binary login only signs in"
  fi
}

main "$@"
