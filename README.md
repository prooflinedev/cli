# Proofline CLI

The command-line client for the [Proofline review API](https://proofline.sh/docs/). See the [CLI documentation](https://proofline.sh/docs/cli/) for commands.

This repository is the published distribution of the Proofline CLI. `openapi.public.json` is the generated public API contract pinned for this revision. During the build, `build.rs` generates request URLs for the operations it declares. [Open an issue](https://github.com/prooflinedev/cli/issues) for changes to `openapi.public.json`, generated code, or workflows. Pull requests are welcome for the hand-written installer in `install.sh`, commands in `src/`, release scripts in `scripts/`, and tests in `tests/`.

## Installation and setup

On Linux and macOS, install the CLI and start setup from your coding agent's shell:

```sh
curl -fsSL https://proofline.sh/cli | sh
proofline init
```

`curl -fsSL https://proofline.sh/cli | sh -s -- --setup` also registers the MCP server with whichever of Claude Code, Cursor and Codex the machine has, in one line per agent, then runs `proofline init`. It leaves an agent with no configuration in the home directory alone and names it. When `proofline agent install` refuses one of those agents, for example because a non-default `CODEX_HOME` is set, the installer prints the reason and the `proofline agent install CLIENT --print` command, skips that agent and continues; its last line names each skipped agent. A download or checksum failure still stops the installer.

If you started on the signup page, use the `proofline init` command it gives you. Its organization options select the team shown on that page. Before starting a new sign-in, init runs the local checks from `proofline doctor --env`. It skips these checks when it can reuse your stored sign-in.

If you set either `PROOFLINE_CLERK_ISSUER` or `PROOFLINE_CLERK_CLIENT_ID`, init stops before requesting authorization unless both are set and the issuer is a valid origin. Set them to your Clerk instance’s HTTPS origin and client ID, or unset both to use the deployment’s sign-in settings. Run the doctor command printed on standard error, then retry init.

If a CA bundle or proxy setting blocks sign-in, run the doctor command printed on standard error in the same shell and directory. It uses the same CLI and service and inherits your shell’s trust settings. If you selected a different bundle with `--ca-cert`, the command includes its absolute path even if the file is missing. If the bundle fails to load and the service address is invalid, the command uses `--offline` until you correct `--base-url`. Apply the reported fixes, then retry init.

A `proofline` on `PATH` that is another binary or missing, a Claude Code MCP file that is unreadable or managed without a Proofline entry, or a managed MCP policy that is unreadable, excludes the `proofline` server or requires a command the CLI cannot verify, affects only Claude Code's MCP server: init prints the fix and continues, and writes no MCP configuration. `proofline doctor --env` still exits nonzero for these. Approve sign-in if prompted. For GitHub, install the GitHub App if it is missing. For GitLab, init reports whether the group is connected and projects are selected. Run `proofline --org ID setup` to open setup for that organization.

Run `proofline init` in your checkout to fill in the repository name. If the repository named by your Git `origin` remote is linked to the selected organization, the setup commands and coding-agent brief use its full path in place of `OWNER/REPO`. On GitHub, Rung 1 shows how to search for that repository’s open pull requests before listing candidates across the organization. Rung 2 uses the same path for `config get --explain` and `doctor`, unless setup status reports that another repository's file needs attention.

For scripts, `proofline init --json` prints the organization ID (`organization_id`), repository path (`repository`) and setup lines (`ladder`). If Proofline can’t confirm the link, `repository` is `null` and the commands keep `OWNER/REPO`.

After sign-in and any required installation, init prints the setup ladder. Rung 0 is the sign-in. Rung 1 tracks the first completed review. On GitLab, open or update a merge request in a selected project with automatic code reviews enabled. Check progress with `proofline --org ID setup status`. On GitHub, init shows the running or stopped attempt, or up to six setup gaps with the commands that pick one repository and request its review. If only a recently closed pull request qualifies, Rung 1 links to the console's First review step, where you can see the pull request and confirm its review. Setup can stop there. Rungs 2 to 4 are optional and name the commands for `.proofline.yaml`, Slack and cloud evidence. When setup status reports rung states, Rung 2 says whether the repository file is done, needs attention in a named repository or is not started. When a file needs attention, Rung 2's commands and its paragraph of the brief name that repository, and the other steps keep your checkout. If your checkout is a different repository, the `doctor` line says to run it in a checkout of the affected one; init does not run it or change directory. When setup status reports Slack as connected, in progress, needing attention or not connected, Rung 3 shows that state without reading the connection list. If setup status omits Slack or returns an unrecognized state, init reads the list once with the same organization, sign-in, service and trust settings it used for setup. Without `org:read` or if the read fails, Rung 3 shows the command without a state. Rung 4 says whether Kian's cloud evidence is done, pending or not started, naming the environment when setup status does. When the service reports no rung states, Rung 2 shows only its heading and Rung 4 uses environment evidence. Ready evidence never means an environment was checked. The initial browser approval includes `org:read` for all three optional rungs. If your sign-in lacks a requested permission, run the login command above Rung 2. If you ran `proofline init --no-browser`, that command also includes `--no-browser`. Open the address it prints in a browser to approve the additional permissions. `PROOFLINE_TOKEN` takes precedence over a stored sign-in. If it lacks `org:read`, replace it with a token that grants that scope or unset it before signing in. Each command that reads the organization names it with `--org`, and with `--base-url` when init used a service other than `https://proofline.sh`, so it reaches the same organization when you copy it into the same shell. When init ran with `--ca-cert FILE`, each of those commands also names that file with `--ca-cert`, as an absolute path quoted as one shell word, so it trusts the same corporate root from a repository checkout; a bundle selected by `PROOFLINE_CA_CERT` stays in the environment instead. When the first `proofline` on `PATH` is another binary or there is none, each command starts with the full path of the binary that ran init. Run `proofline setup status` to see every gap. Proofline counts the App as installed only when setup status names the installation's settings address. When setup status neither names that address nor asks for an installation, init prints the ladder without waiting for an installation.

`proofline init` reuses a stored sign-in that holds the setup scopes, including `setup:write`, `org:read` and `org:configure`. Otherwise it signs in again and asks for the stored sign-in's scopes plus the setup scopes, so it also adds configuration access to an existing sign-in. With `--organization github/LOGIN` or `--organization gitlab/GROUP_PATH` and neither `--org` nor `PROOFLINE_TOKEN`, init first asks Proofline which organization the stored sign-in is for, and reuses it only when Proofline records that organization on the named provider under the named GitHub login or GitLab group path, ignoring case as both providers do. A self-managed GitLab group is named the same way; Proofline's recorded host tells it apart from one on GitLab.com. Init never reuses the stored sign-in for a name in any other form; it signs in with the name unchanged, and Proofline refuses a form it does not accept. Otherwise it signs in to the named organization before it reads setup status, and the new sign-in replaces the stored one.

After sign-in, `init` waits up to 15 minutes for the GitHub App installation. Set a different limit with `--timeout MINUTES`. The limit includes status requests and the pauses between them. Only answers received before the deadline count. Use `--timeout 0` to check once without polling, or `--no-browser` to print the install address without opening it.

When standard output is not a terminal, as when a coding agent runs `init`, or with `--brief`, the ladder is followed by a short pointer for a coding agent that maps each step to its hosted tool and command. On standard error, `Signed in to Proofline organization <ID>.` gives the ID to pass to `proofline --org <ID> setup status`.

Exit code 0 means `init` printed the ladder. If the last status before the deadline says the installation is missing or needs an owner's approval, `init` prints the next step and exits with code 2. A refused sign-in or token gives exit code 3. Retry after exit code 4, which means Proofline was unavailable during sign-in, organization lookup or setup, or no status arrived before the deadline. `proofline setup guide` prints the pointer with placeholders and needs no sign-in. When a token in `PROOFLINE_TOKEN` works in more than one organization, add `--org ORGANIZATION_ID` to `init` and every later setup command, so each reads the organization you authorized.

`proofline setup status` refreshes the gap list. At a terminal, each gap is a block: its scope (`Organization` or the repository's full name) and gap code, then a sentence naming what is missing, then the command to run on its own indented line. When standard output is a pipe or file, each gap is one line with its scope, sentence and command. A command names `--org` only when the sign-in is `PROOFLINE_TOKEN`; a stored sign-in already selects its organization. When you select a service other than `https://proofline.sh` with `--base-url` or `PROOFLINE_BASE_URL`, each command also names it with `--base-url`, so a command copied into the same shell reaches that service. When you pass `--ca-cert FILE`, each command also names that file with `--ca-cert`, as an absolute path quoted as one shell word, so it trusts the same corporate root from a repository checkout; a bundle selected by `PROOFLINE_CA_CERT` stays in the environment instead. `proofline doctor --status` and `proofline status` print gaps the same way; for a review model or cloud gap, `doctor --status` also names `proofline setup status --json`, whose blockers hold the details. While the GitHub App is missing, `doctor --status` also prints the recorded HTTPS install page, which shows any request waiting for an organization owner's approval; without one, the gap's command still applies. It labels the existing installation's settings page separately when a gap that an owner closes there is open. For a cloud trust or connection gap, follow its command and use the recorded repair link when someone needs to act in a browser. `proofline setup status` prints `First pull request review complete.` once Proofline records the completion. Until then, it names a running first review or retry, or shows the latest failed or incomplete attempt with its review ID and the `proofline findings --review ID` command that opens it. That attempt says Proofline reviews the next pull request only when the status reports code review `ON`, no gap or repository import remains and reviews do not run on deployments only; otherwise, or when the service omits the policy, it shows the attempt and its command without that promise. When no attempt is recorded and only a recently closed pull request can take the first review, it links to the organization's First review step in the console, where you see that pull request and confirm its review; the CLI does not request it. Missing repository access and an unfinished repository import come first. `proofline status` prints the same first-review lines while setup is delegated. Import activity and any recovery link appear before the gap list. When there is no review or import activity to report and the gap list is empty, the command prints `Setup has no gaps.`, which does not establish whether an environment was checked. After the gaps, it prints the state of the optional Rungs 2 to 4, `.proofline.yaml`, Slack and cloud evidence, as done, in progress, needs attention or not started, when the service reports them. Rung 2 names the repository whose file needs attention. `proofline setup status --json` prints the complete hosted status, including gap codes, readiness, blockers, links and first-review candidates. `proofline setup candidates [--query NAME]` lists the repositories and environments an answer may name. At a terminal, it prints the repositories, then the environments, each with its name and the ID an answer takes, and says when `--query` must narrow a list cut short. `--json`, or standard output that is a pipe or file, prints the tool's JSON document instead. Both need `setup:write`, like `proofline config get`. The agent saves answers with the [configuration commands](#configuration).

To sign in outside setup, run `proofline login`. To open the organization selector in your browser, run `proofline setup`. To go straight to setup, use `proofline setup --organization SLUG` for a GitHub organization or `proofline setup --organization gitlab/GROUP_PATH` for a GitLab group. Include the full path for a subgroup, as in `gitlab/team/cloud`. Add `--print` to print the address without opening a browser.

`proofline login` and `proofline init` use the sign-in your Proofline console offers. Where the console signs people in through Clerk, the CLI opens the sign-in page in your browser, or prints a code and an address on a host that cannot open one. With no options, `proofline login` keeps a sign-in with your full access in the organizations you choose on that page. When only one of them admits CLI sign-in, the CLI keeps the sign-in for it. When several do, a terminal shows them as a numbered list and you type the number of the one to keep; without a terminal, the CLI lists their names and IDs and stores nothing, so run it again with `--org ORGANIZATION_ID`.

To sign in to one organization, run `proofline login --organization github/LOGIN` or `proofline login --organization gitlab/GROUP_PATH`. Include the full path for a subgroup, such as `gitlab/team/cloud`. With Clerk, Proofline resolves the name among your authorized organizations and issues a token for that organization with the default review scopes (`reviews:read`, `findings:read` and `reviews:request`). If the name matches no organization or several, or the approved ID differs from `--org`, the CLI keeps your previous sign-in.

With `--scope`, `--add-scope` and in `proofline init`, the CLI exchanges the sign-in for a Proofline token limited to the requested scopes and keeps only that token. `--scope` replaces the stored sign-in's scopes, so list every scope you want. `--add-scope SCOPE` asks for the stored sign-in's scopes plus each one you add, or for the default review scopes plus them when nothing is stored; repeat it for several. Where the console does not offer Clerk, the CLI uses the device sign-in on the console's approval page. `PROOFLINE_TOKEN` takes precedence over every stored sign-in.

`proofline login --mcp --org ORGANIZATION_ID` adds the separate sign-in that the commands that call MCP tools use. MCP sign-in requires the organization ID and does not accept `--organization`. Coding agents sign in to the hosted MCP server themselves and need none of it. When one of those commands, such as `ask`, `wiki`, `architecture` or a plain `config get`, finds that sign-in missing, expired or for another organization, it names this command with the organization once, a non-default `--base-url` and the `--ca-cert FILE` you gave, as an absolute path quoted as one shell word. When the first `proofline` on `PATH` is another binary, the command starts with the full path of the one that ran. On a headless SSH host, the CLI prints a Clerk authorization URL and an SSH port forward. For a fixed port, run `proofline login --mcp --org ORGANIZATION_ID --port 8765` on the host. In a second terminal on your own machine, run `ssh -L 8765:127.0.0.1:8765 -N SSH_HOST` with your SSH destination in place of `SSH_HOST`. Keep that connection open while you finish sign-in at the printed URL in your local browser.

When a command fails, the CLI prints `error:` and what failed, then at most one `hint:` line with the command to run next. Running `proofline --setup` hints that `--setup` belongs to the installer, and names `proofline init` for first-time setup and `proofline setup` for browser onboarding.

`proofline update` replaces the binary the installer put in `~/.local/bin`, or in `PROOFLINE_INSTALL_DIR` when you set it, and an interactive command suggests it when a newer release exists. A source build or package-manager installation is told to update the way it was installed instead.

`proofline completions SHELL` prints a completion script for `zsh`, `bash`, `fish`, `powershell`, or `elvish` without signing in or making a network call. For example, add `source <(proofline completions zsh)` to `~/.zshrc`.

### Terminal output

Use `proofline --color never findings --pr 7` to turn off colors for one run,
or set `NO_COLOR=1` in your environment to turn them off in the default `auto`
mode. In `auto`, the CLI checks stdout and stderr separately and colors text
on each terminal stream unless `TERM=dumb`. A non-empty `CLICOLOR_FORCE` other
than `0` forces color in `auto`, even through a pipe, unless `NO_COLOR` is
non-empty. To keep colors in a pager, run
`proofline --color always findings --pr 7 | less -R`. `always` and `never`
override the environment. With `--json`, the result on stdout is plain JSON in
every color mode.

During a review or approval wait, an interactive stderr shows one line with a
spinner, the current phase and the time elapsed since the line first appeared.
The CLI clears it when the wait ends. If stderr goes to a file or pipe, or
`TERM=dumb`, the CLI writes one plain line when the wait starts and another
each time the phase changes. Each line records the elapsed time at that moment.
The same progress rules apply in every color mode.

### Windows installation

Official releases include `proofline-x86_64-pc-windows-msvc.tar.gz` with `proofline.exe`. The Unix shell installer does not run on Windows. Before you extract the archive, follow the [Windows instructions](https://proofline.sh/docs/cli/#windows), which own the PowerShell block that verifies it. Choose a release tag; the block downloads that release's archive and `SHA256SUMS`, checks the archive's SHA-256 against `SHA256SUMS`, and runs `gh attestation verify` to confirm that the release workflow built the archive from the commit the tag names. It extracts only when both checks pass. These are the checksum and build attestation that the console's setup prompt requires. Put `proofline.exe` in a directory on `PATH`, then return to the setup prompt or run `proofline init`. The CLI stores the sign-in in Windows Credential Manager. To update, close running Proofline processes and repeat the verification with the new release tag before replacing the executable. The self-update command does not install Windows binaries: `proofline update` refuses on Windows and names the archive, and the update notice names the new version's archive download instead of `proofline update`.

On Linux, coding agents that omit `DBUS_SESSION_BUS_ADDRESS` and `XDG_RUNTIME_DIR`
can still use the stored sign-in when the standard `/run/user/<uid>/bus` socket
is available. An explicit bus address or runtime directory keeps precedence.
`PROOFLINE_TOKEN` continues to take precedence over the stored sign-in.
On Linux and macOS, when the keychain cannot be reached, such as in a shell over
SSH or in a container with no Secret Service bus, `proofline login` keeps the
sign-in in an owner-only credential file instead and says so after you approve:
`$XDG_CONFIG_HOME/proofline/credentials.json`, or
`~/.config/proofline/credentials.json` when `XDG_CONFIG_HOME` is unset. The CLI
keeps its directory at mode `0700` and the file at `0600`, and refuses a file that
another user owns or that group or others can access. Later commands read the
keychain first, then this file. A locked keychain, or one that refuses access, is
not bypassed, and Windows has no credential file. In those cases, and when the
file cannot be used either, `proofline login` refuses before any approval. It
names `/account/tokens` in the console, where the person creates a personal token
to set as `PROOFLINE_TOKEN`, or `/setup` for a sign-in that asks for setup scopes.

The keychain holds one entry for each console, with every sign-in kept for it:
service `proofline`, account `<console origin>#sign-ins`. A `proofline` process,
reads that entry once and keeps it in memory,
so macOS asks for keychain access at most once per process when it has to ask.
The CLI reads the entry again before a sign-in, renewal or logout so it keeps
what another process stored. It also checks for a newer entry when a Clerk
sign-in expires or the MCP server rejects it with HTTP 401. Releases before this one kept up to three entries per console.
The first command after an update moves them into the one entry with no new
sign-in, which can ask for access to each old entry once. An earlier release
does not read the new entry; sign in again after a downgrade.

`proofline logout` removes every sign-in kept for the selected console
(`--base-url` or `PROOFLINE_BASE_URL`) from both the keychain and the credential
file, and leaves other consoles' sign-ins in place. A removed token stays valid
until it expires unless you revoke it under Personal tokens in the console. When
the keychain is locked or refuses access, logout reports the error and removes
nothing; unlock it and run logout again.

On a terminal, `proofline status` prints the console, the organization (with
its name when the sign-in recorded one), where the token comes from, what it
can do, when it expires and whether the server accepts it. A sign-in with
`scans:request` can request whole-repository reviews, and at a terminal both `proofline login`
and `proofline status` add that starting one also requires the organization's
admission to the Scheduled scans private beta. A sign-in that holds
`scans:request` without `reviews:read` is checked against the repository-name
lookup that scope opens, so `server:` reports only that the server accepted the
token for that lookup, not that the organization is admitted. A sign-in that may
hold the browser-delegated setup grants also shows whether they are active, and
the setup gaps under a `Setup status:` heading, after any first-review or import status that `proofline setup status` prints. It reads the gaps with that same sign-in and organization, even when a separate MCP sign-in is stored, and reports them as unavailable when the server refuses the read. When standard output is a pipe or
file, it prints the same facts as lowercase `key: value` lines for scripts:
`console:`, `organization:` (the ID), `token:`, the exact `scopes:`, `expires:`
in whole hours, `server:`, then any `setup delegation:` line and one line per
setup gap with `--org`. `proofline status --json` prints the
same readout as one object: `signed_in`, `console`, `organization` (`id`,
`name`), `credential` (`source` of `environment`, `keychain` or `file`, and
`kind` of `proofline` or `clerk`), the exact `scopes`, `expires_at`, `expired`,
`server` (`probe`, `reachable`, `accepted`, `http_status`, `error`) and `setup`
(`delegation`, `gaps`, `blockers` and any read errors). Each sign-in or
`init` command that `status` suggests for an expired or refused token, an ended
setup delegation or a missing sign-in names `--base-url` for a service other
than `https://proofline.sh`, the organization once with `--org`, and the
`--ca-cert FILE` you gave as an absolute path quoted as one shell word; a
bundle selected by `PROOFLINE_CA_CERT` stays in the environment. When the
first `proofline` on `PATH` is another binary or there is none, the command
starts with the full path of the running binary. With `PROOFLINE_TOKEN` set,
`status` says to replace or unset it before signing in, because it takes
precedence over a stored sign-in. Without a sign-in, it
names `proofline init` and `proofline login` on a terminal, prints nothing on
a pipe and reports the missing sign-in as an error, or prints
`{"signed_in": false, "console": ...}` with `--json`, and exits 1. It also exits
1 when the server refuses the token or cannot be reached.

A token that works in one organization needs no
`--org`: commands that target an organization read it from the server.

### MCP agent registration

To register MCP without a prompt, run `proofline agent install CLIENT --yes`. Supported clients include `claude-code` (or `claude`), `cursor`, `codex`, `gemini`, and `kiro`. Without `--yes`, the command previews the entry and asks for confirmation, while `--print` previews without writing. With `--yes`, `--quiet` skips the preview and prints one line naming the configuration file. `--if-present` skips agents without an existing profile. New entries point the agent at the hosted MCP server, `<base URL>/mcp`, in the agent's own format and store no credentials. The agent signs in through your browser with OAuth: the confirmation names the step, such as `/mcp` in Claude Code, `codex mcp login proofline` or `/mcp auth proofline` in Gemini CLI. An entry an earlier release wrote, which started the retired `proofline mcp` bridge, is replaced in place with the hosted entry for the selected `--base-url`. Other existing Proofline entries remain unchanged. The agent itself must trust the deployment's certificate; `--ca-cert` no longer reaches the entry. `proofline mcp` now exits with an error that names the hosted address and this command.

For Claude Code, the default `--scope user` writes to `~/.claude.json` or to `.claude.json` in the directory selected by `CLAUDE_CONFIG_DIR`. To register Proofline for a project, run `proofline agent install claude-code --scope project` from the directory where you start Claude Code. The installer writes `.mcp.json` there. If your organization deploys `managed-mcp.json`, the installer prints the missing entry for your administrator to add. The installer checks the entry it keeps or proposes against Claude Code's `managed-settings.json`. A policy warning leaves installation and CLI sign-in available. Only your administrator can change the managed policy.

Run `proofline doctor --env` from the same directory and shell to check which executable is on `PATH`, the user, project, local and managed MCP registrations, the Proofline Claude Code plugin, the managed MCP server policy, the proxy settings and the CA bundles. Doctor uses those proxy and CA settings to probe the Proofline origin once. It probes the Clerk issuer once if a new sign-in would use Clerk. For each host, doctor reports whether it is reachable, fails TLS verification (with the CA setting to add your corporate root to) or is unreachable.

Claude Code uses Node for hosted connections. If your corporate CA is set only through `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` or `--ca-cert`, doctor tells you to set `NODE_EXTRA_CA_CERTS` in the shell that starts Claude Code. This applies to a hosted entry and to the enabled plugin, even when your local, project or user entry uses stdio. If an exclusive `managed-mcp.json` selects stdio, the plugin’s hosted server does not run.

An explicit `PROOFLINE_CLERK_ISSUER` and `PROOFLINE_CLERK_CLIENT_ID` pair selects the issuer. Setting only one variable or giving an invalid HTTPS origin fails the issuer check and skips the issuer probe. With neither variable set, doctor probes the published issuer if the deployment defaults to Clerk or you set `PROOFLINE_CLERK_DISCOVERY=1`. Otherwise, doctor explains that it skipped the issuer because Proofline device sign-in is the default. The `NO_PROXY` check warns about matches for the Proofline origin and the selected issuer only. A match does not fail the check.

An HTTP 404 during discovery means the deployment publishes no Clerk settings. It fails the check only with `PROOFLINE_CLERK_DISCOVERY=1`. Any other HTTP error or unreadable or invalid settings fail the check and skip the issuer probe. Add `--offline` to keep every check local. Add `--json` for machine-readable diagnostics.

The Claude Code repair commands from `doctor --env` and `init` keep your non-default `--base-url`. If `PATH` points to a different CLI or cannot find one, the commands use the running executable’s full path. Run them in the same shell and directory to keep your Claude profile and project. If the service address is invalid, correct `--base-url` and run the check again.

Doctor and init check the server in `managed-mcp.json` when your organization supplies that file. Claude Code then starts only the managed servers, and the installer declines every scope, so doctor still lists the user, project and local entries but suggests no install or replacement for them. Instead it asks your administrator to add or replace the entry that `proofline agent install claude-code --print` shows, or to make an unreadable or malformed managed file readable JSON. Otherwise, they look for the local `proofline` entry that `claude mcp add` records for this directory in the user `.claude.json`. Next they check the project's `.mcp.json`, then the user entry, then the plugin. If `disabledMcpjsonServers` lists `proofline`, doctor names the file where you can remove it and skips the declined project entry.

Doctor looks for `proofline@proofline` under `enabledPlugins` in the user's `settings.json` in `~/.claude` or `CLAUDE_CONFIG_DIR`, then in the project's `.claude/settings.json` and `.claude/settings.local.json`. The last file that names the plugin decides whether it runs. When the plugin is enabled, doctor skips install suggestions and checks its server URL even if you've also registered a server manually. The plugin appends `/mcp` to `PROOFLINE_BASE_URL` and uses `https://proofline.sh/mcp` by default. The plugin starts its own server beside a user, project or local entry, so doctor checks the plugin's URL on its own. When that URL reaches a deployment other than the selected one, doctor reports the plugin as a problem, keeps the manual entry's result and names the `PROOFLINE_BASE_URL` to set in the shell that starts Claude Code. A `managed-mcp.json` server runs alone, so doctor skips this check when one is present. If `strictKnownMarketplaces` excludes the plugin's marketplace, ask your administrator to allow `{"source": "github", "repo": "prooflinedev/skills"}`.

The policy check reads `managed-settings.json` beside `managed-mcp.json`. A matching `deniedMcpServers` rule blocks the server even when `allowedMcpServers` allows it. A name-only allowlist must include `proofline`. If the allowlist contains a `serverUrl` rule, the hosted entry's URL must match one, where `*` matches any run of characters. A `serverCommand` rule constrains only stdio entries. Doctor reports an entry that starts the retired bridge as a problem in the user, local, project and managed scopes. That includes a hand-written entry that runs `proofline`, or this binary's path, with only the `mcp` argument. The installer replaces only an entry it wrote, so for a hand-written one Doctor names the entry to remove before the install command, and for a read-only or managed file it names the owner or administrator who replaces it. Doctor never prints the entry's arguments or environment and leaves a wrapper, a variable or another command unclassified.

Doctor reads the plugin's `enabledPlugins` answer from `settings.json` in `~/.claude` or the `CLAUDE_CONFIG_DIR` directory, then from the project's `.claude/settings.json` and `.claude/settings.local.json`; the last file that names `proofline@proofline` decides. The plugin's server URL is `PROOFLINE_BASE_URL` followed by `/mcp`, or `https://proofline.sh/mcp` when the variable is unset. With the plugin enabled, doctor suggests no other install. When the managed settings set `strictKnownMarketplaces` and no entry admits `{"source": "github", "repo": "prooflinedev/skills"}`, doctor reports the enabled plugin as a problem for your administrator. A project entry named in `disabledMcpjsonServers`, in `.claude.json` or a settings file, is a problem: doctor names the file to remove it from and checks the next registration instead.

If the check cannot determine the URL or command, for example because it contains an environment variable, ask your administrator to compare the entry with the policy. The check never runs the command or prints its arguments. A missing policy file shows as absent and an unreadable one as a problem.

Because an install keeps an existing entry, a stdio entry whose absolute command no longer names an executable file is a problem: the check names the path and tells you to remove the entry and install again in that scope, or to ask the file owner or administrator to replace it with the `--print` entry.

For Codex's default configuration, add the entry to `~/.codex/config.toml` with this command.

```sh
proofline agent install codex --yes
```

If `CODEX_HOME` points to a different directory, preview the server entry without editing your configuration.

```sh
proofline agent install codex --print
```

Copy the printed `[mcp_servers.proofline]` section into `config.toml` in the directory selected by `CODEX_HOME`.

Native knowledge, fix and configuration commands send the selected organization as `organization_id` in each MCP tool call. These commands need a person's token: a service account key reads only reviews, findings and review guidance over MCP, and the server refuses it the rest. With a `PROOFLINE_TOKEN` that works in more than one organization, select an authorized UUID using `--org ORGANIZATION_ID` or `PROOFLINE_ORGANIZATION_ID`; the flag takes precedence. A token that works in exactly one, such as a personal token, needs neither. A stored device sign-in uses its approved organization and refuses a different selection. For example, `proofline --org ORGANIZATION_ID config get` targets that organization with a shared MCP OAuth credential. Selection grants no authority: the server checks each call, and a foreign target returns its refusal with a nonzero exit. MCP OAuth credentials remain limited to MCP and cannot use REST commands.

## Request private beta access

If you’re an organization administrator, request access in the Proofline console.

1. Open **Settings → Workspace → General & Notifications → Private beta**.
2. Select **Show features in private beta** to expand the list.
3. Choose **Request access** next to the feature.

## Reviews, history, and reruns

`proofline review --path src/main.rs` reviews only that file's local changes against the normal merge-base. The path is literal and repository-relative; the command refuses directories, globs, and `..`. Combine it with `--staged` to read the index, or `--include-untracked` to select a new, non-ignored file. The command preserves the real index and applies the usual secret preflight. You cannot combine `--path` with pushed-commit, range, or pull-request review.

`proofline review --preview` prepares the same local snapshot as a normal local review and prints what it would upload without contacting Proofline. It runs the same literal path checks, patch limits and secret preflight, and uses the same `--staged`, `--include-untracked`, `--path`, `--allow-path` and `--remote` selections. Add `--json` for one versioned manifest on standard output; human output lists the base commit, selection, changed file paths, patch byte count, patch SHA-256 and local preflight status. Preview is local-checkout-only: `--pr`, `--commit`, `--range`, `--files`, `--verify`, `--full`, `--no-wait`, `--fail-on`, `--schema`, an explicit `--repo` and an explicit `--timeout` are refused. It exits 0 when local checks pass, including an explicit empty patch, and 1 when preflight blocks the patch or the snapshot cannot be prepared. A preview never creates, looks up or polls a hosted review; `upload_performed` is always false.

```text
proofline review --preview
proofline review --preview --staged
proofline review --preview --include-untracked --json
proofline review --preview --path src/main.rs
```

The manifest schema is `proofline.review-preview.v1`. `selection` is `TRACKED`, `STAGED` or `INCLUDE_UNTRACKED`; `path` is the exact selected path or null; `files` holds one nullable `old`/`new` pair per patch entry in patch order; `patch_bytes` counts UTF-8 bytes; and `patch_sha256` is the local SHA-256 of exactly the patch bytes that a normal review would send. That digest is not the server's `patch_digest`, a commit SHA or an attestation. `preflight.status` is `PASSED`, `BLOCKED` or `EMPTY`, and `preflight.code` is a stable `SENSITIVE_PATH`, `SECRET`, `INVALID_PATCH` or `INVALID_ALLOW_PATH` code only when blocked. The detailed diagnostic remains on standard error. A blocked manifest sets `patch_sha256` to null so it does not publish a fingerprint of a rejected secret-bearing patch. An empty patch has the SHA-256 of zero bytes. Failures before a valid snapshot exists, such as an invalid path, Git unavailable, an unsupported external filter, an oversized patch or a missing object, exit nonzero without a partial manifest.

```json
{
  "schema": "proofline.review-preview.v1",
  "base_commit_sha": "<full commit SHA>",
  "selection": "TRACKED",
  "path": null,
  "changed_files": 2,
  "patch_bytes": 49357,
  "patch_sha256": "<64 lowercase hex characters>",
  "files": [
    {"old": "src/main.rs", "new": "src/main.rs"},
    {"old": null, "new": "src/preview.rs"}
  ],
  "preflight": {"status": "PASSED", "code": null},
  "upload_performed": false
}
```

A preview reads no credentials, skips release discovery, blocks Git transports and lazy fetching, disables Git hooks and fsmonitor helpers, and makes no Proofline request. Working-tree previews refuse paths whose effective Git attributes select an external clean or process filter, because such a filter is an arbitrary program (Git LFS is one example) that could run outside the isolated snapshot. They also refuse a repository that configures a filter driver literally named `unspecified`, `unset` or `set`, because Git reports those names the same way as its own absent-attribute markers. Staging applies fail-closed overrides to the clean or process filter drivers discovered during inspection, so a changed attribute cannot execute one of those drivers. Preview assumes Git configuration is not modified concurrently: a filter driver added after inspection is not in the guard set and is not covered. The diagnostic recommends staging the intended files and using `--staged`, which reads the existing index without running a filter, or running the normal review knowingly. Normal local reviews keep configured filter behavior for compatibility. Preview is not a hardened sandbox for a malicious repository, Git executable or environment, and it does not claim network isolation beyond these tested blocks.

Local review preparation copies the index into a temporary directory and now also writes new Git objects to a scratch object store. The checkout's object store is attached as a read-only alternate, so existing commits, packs and alternates remain readable without copying the repository. A split index keeps its shared-index metadata in scratch storage, so expanding it does not rewrite the checkout's shared index. The real index, refs, configuration and working tree are not changed. The guarantee covers Git's own snapshot object writes, not arbitrary code an external filter may run during a normal review. Scratch state is removed when preparation finishes normally or unwinds; abrupt termination such as `SIGKILL` cannot be guaranteed to clean up, and this is not secure deletion. Temporary object storage can exceed the patch size because Git stores complete blobs.

`proofline reviews --repo OWNER/NAME` returns the repository's 20 newest reviews, each with its console link, and sets `truncated` when more exist. It resolves the full repository path, including any subgroups, within the selected organization. An unknown or unreadable repository returns a not-found error. Use `--repository-id UUID` to select by ID. The two selectors are mutually exclusive. Both use the API v2 operation `find_repository_reviews` and require `reviews:read`. Add `--pr NUMBER` or `--head-sha SHA` (a full commit SHA) to narrow the results to one pull request or commit; both need `--repo` or `--repository-id`.

Add `--search TEXT` or `--cursor CURSOR` with `--repository-id` instead to page the repository's reviews, one page with its continuation metadata. They cannot be combined with `--repo`, `--pr` or `--head-sha`. `--search` takes the console's Reviews search: plain words must each appear in the repository name, title, number, author or head commit, quotes keep a phrase together, and qualifiers such as `type:scan` filter by field. Without a repository selector, `proofline reviews` pages the organization's reviews.

To list saved whole-repository reviews for a repository, replace `UUID` with its repository ID.

```sh
proofline reviews --repository-id UUID --search type:scan
```

If the table ends with `More: --cursor CURSOR` or the JSON has a `next_cursor` value, use that value in place of `CURSOR` and keep both filters.

```sh
proofline reviews --repository-id UUID --search type:scan --cursor CURSOR
```

You can read retained reviews you have access to even if your organization is outside the Scheduled scans private beta. Starting a new whole-repository review requires admission to that beta.

`proofline reviews candidates` lists up to 20 open GitHub pull requests or GitLab merge requests eligible for a first review. Listing candidates starts no review. Use `--search TEXT` to match a title, repository or project path, author login or number. The command needs `reviews:read`. GitLab also requires a current browser grant for each project. A bearer token alone cannot read those merge requests.

`proofline routing REVIEW_ID` reads recorded routing. At a terminal it prints the routing plan, then one block per finding with its placement, rule, reason codes and the reasons the record gives, in the recorded order, and says when the review recorded none; with `--json`, or when stdout is not a terminal, it prints the JSON document. `proofline run --repo owner/name --pr 7 --run 2` reads one retained run. At a terminal it prints the run's number, status, head commit, start and finish times, finding count and console link, then one line per finding with its severity and claim. When a completed run's assessment is incomplete, it shows `INCOMPLETE` with the gap codes that the review detail reports, and its finding count covers only the findings recorded so far. When a gap is `OUT_OF_CREDITS`, the review detail, the run and the open findings list add one next step that matches what ran out. For the code review alone, a model manager can use the Free tier when the repository's model uses the organization's active API key, unless the organization requires zero retention; otherwise hosted credits come through Billing or sales. Environment checks need hosted credits through Billing or sales, because an organization key funds eligible code reviews only. When both ran out, the step says which part the key can cover and that environment checks still need hosted credits. Then run the review again. JSON output and exit codes are unchanged. With `--json`, or when stdout is not a terminal, it prints the JSON document. `proofline history --repo owner/name --pr 7` reads the newest page of recorded runs. When more exist, the table ends with `More: --cursor CURSOR` and the JSON document carries `next_cursor`; pass that value with `--cursor` to the same command to read the next page. These commands can find the reviews your token can still read after a repository disconnects. With a clone URL or Git remote, they resolve the project on its registered host and read its runs by repository ID. A repository with no reviews in the organization exits nonzero. `proofline findings --pr 7` finds the pull request's newest review through the same route and counts only runs of the repository whose full name matches. None of these commands reads the organization's review list.

Read a stored walkthrough with the selected organization and `reviews:read`. Like the [knowledge commands](#knowledge), this calls a hosted MCP tool (`get_walkthrough`). It never requests generation.

```sh
proofline walkthrough --review REVIEW_ID
```

At a terminal, the command shows the reviewed repository ID and head commit even when no citations remain. For older servers that omit the repository ID, it uses the first available citation or shows the head alone. When the service supplies links to a referenced issue or the reviewed change, the command shows its title in the text and lists the destination once below the parts.

Each explained part keeps its original number. Read the revision under each sentence to find the cited lines. For example, after a rename the old path belongs to the base commit and the new path belongs to the head.

```text
Walkthrough of review 0199abcd-1000-7000-8000-000000000001
Repository 0199abcd-1000-7000-8000-000000000003 at 4b825dc642cb6eb9a060e54bf8d69288fbee4904
https://proofline.sh/orgs/by-id/0199abcd-1000-7000-8000-000000000002/reviews/0199abcd-1000-7000-8000-000000000001/walkthrough

Address Slow cache lookups.

2. Move the cache
  The old handler read the store directly.
    BASE 83cfd31ea6cc38ac7cfc0ca602ad6dcb65fa731e  src/store.rs:14
  The new handler checks the cache first.
    HEAD 4b825dc642cb6eb9a060e54bf8d69288fbee4904  src/cache.rs:14-16

Slow cache lookups  https://git.example/acme/api/issues/5

Scorecard
  Readers can get stale data after an update.
  - The update writes to the store without clearing the cache.
```

If a citation lacks a commit, the command prints `(commit unavailable)`. Changes without explanations appear together after the numbered parts with any supplied descriptions. Follow the console link to see the files or read the remaining parts of a shortened walkthrough.

When the service returns a complete walkthrough with a scorecard explanation, the terminal shows **Scorecard** after the parts and links. Each bullet gives the claim of a finding the explanation cites. With `--json` or piped output, the command prints the original tool document.

If the review has no stored walkthrough, the command says so, prints the console link when available and exits 0.

To request a walkthrough, follow the console link. On the latest review’s **Walkthrough** tab, choose **Write a walkthrough** to ask Proofline to write one for the reviewed commit.

Your organization must be in the **PR automation** private beta. You need write access to the repository or, on GitLab, the Developer role or higher in the project.

On GitHub, you can also post `@prooflinedev walkthrough` as a pull request comment. On GitHub Enterprise Server, replace `@prooflinedev` with the configured App mention. The comment requests a walkthrough for the pull request’s current head even if you selected an older review.

On GitLab, you can also post `@proofline walkthrough` as a merge request note. The note requests a walkthrough of the latest review of the merge request’s current head.

A refused read or unknown review exits nonzero with the server's message. With `--json` or output redirected to a pipe or file, the command prints the tool's JSON document, including a refusal.

At a terminal, these commands print aligned tables.

- `proofline reviews` shows the review ID, subject, status, head commit and finding count. For local changes, `patch:` marks a revision that identifies a base and patch.
- `reviews candidates` shows the full path, local number, first 12 characters of the head SHA and title. For GitLab, the path includes any subgroups and the number is the merge request IID within the project. If nothing matches, the message includes your search term.
- `history` lists runs by number, status, head commit and review ID.
- `rules-applied REVIEW_ID` lists the applied rules and their sources. For each guideline file, it shows the commit and up to four checked lines as `path:line`, then counts the rest. Use `--json` for all checked lines. Skipped rules follow with the same source and the reason for each skip.
- `config get --explain` shows each setting with its value and source, the owner of any lock and, when the repository's pinned file owns a key whose value comes from another layer, the file line and commit to edit, as in `organization revision 9 (edit .proofline.yaml:2 at 4b825dc642cb)`. A source in a saved document names its layer and revision, then who saved it and when the read returns them, as in `organization revision 9 by Ada Lovelace at 2026-12-08T10:00:00Z`: the author's recorded display name, else their login. An older revision that recorded neither shows the layer and revision alone. A setting that follows another key ends its source with `(follows KEY)`, as a task model that follows `proof` does. When members of an object setting come from other layers or the repository file, an indented row under the setting names each member's JSON pointer and source. For `repository_clusters`, the main row shows the source of the list. Each indented row shows the cluster ID when available and that cluster’s own revision. Use the ID to track a cluster when its position changes from `/1` to `/0`. A source in the repository file names its path, line and abbreviated pinned commit, as in `.proofline.yaml:2 at 4b825dc642cb`, so a newer revision of the branch cannot be mistaken for it. A protected value the service withheld, such as a custom endpoint, shows `Redacted`. On an explained organization read, `API key: Not configured` means there is no organization API key for the effective proof provider. An eligible review can still use a Proofline-managed route. The line does not tell you whether a review will run, which account it will use, or who will pay for it. See [when to supply a provider key](https://proofline.sh/help/fix-review-model-without-provider-key/). `API key: Unknown` means the service sent a key status the CLI cannot read. `API key: Configured; the provider refused the last review with this key at TIME` means the newest review that used the active organization key ended because the provider refused it, and no later review with that key has completed. The key is still configured. The line does not say whether the key works now or whether the next review will succeed. Replacing the key clears the line until a review with the new key is refused. Any other configured key, a deployment-managed provider, or a read without model settings access adds no line. `--json` prints the document's `redacted` flags and `model_key_status` as the service sent them.
- `learnings list` shows the status, repository, ID and sentence.

A paged list ends with `More: --cursor CURSOR`. Server and repository text is printed on one line with control characters replaced. `--json` prints the API document instead, and so does any run whose output is not a terminal, such as a pipe to `jq`, a script or a coding agent: the document is the same one these commands printed before they had tables.

The `FINDINGS` column of `proofline reviews` shows `in report` only when the review row records an audit mode. Open the report to read the findings.

`proofline rerun REVIEW_ID` reruns a pull request review: it reads the original review's pinned head and base commits again, not the pull request's current head, and waits, while `--no-wait` returns its link. Use `proofline review --pr` to review the current head. The server refuses a rerun of a review of local changes, pushed commits or selected files, or of a merge-group, deployment or whole-repository review, and creates nothing. Reruns require `reviews:rerun`. `proofline guidance --repo owner/name` requires `guidance:read`, and `proofline fix-prompt FINDING_ID` requires `findings:read`. Fix prompts are in private beta (`beta-fixes`); an organization administrator can [request access](#request-private-beta-access). Fix prompts print JSON; prompt text remains untrusted. The guidance `rules` list holds the enterprise and organization rules a review that begins now applies, in the order the review applies them, each with its `owner`, `name`, `revision`, `blocks_merge`, `path_globs`, `languages` and `untrusted_text`. A rule applies to a file that matches both its path globs and its languages; an empty list sets no condition of that kind. At a terminal, `proofline guidance` prints one block per rule in that order, with its owner, name, revision, merge blocking, path globs and languages, then its text under an untrusted heading, followed by any other repository guidance. When an older service reports no `languages` for a rule, the output leaves the languages line out. The command says no enterprise or organization rules apply only when the list is present and empty; when the service omits `rules`, it says the service did not report them and still prints the other guidance. The terminal output ends with a reminder that repository rules live in the repository's own files; with `--json`, or when stdout is not a terminal, the command prints the JSON document. Repository rules are not in the list: read them from the repository's own files.

Repository commands use the checkout’s `origin` by default. Use `--remote NAME` to select another remote or `--repo URL` to supply a clone URL. The CLI sends the host and full project path to Proofline, including subgroup names. The CLI reads `github.com` as GitHub and hosts starting with `gitlab.`, such as `gitlab.com` and `gitlab.example.com`, as GitLab. For any other host, such as GitHub Enterprise Server or a GitLab at `code.example.com`, it asks Proofline for the repository as GitHub, then GitLab, then plain Git, and uses the provider your organization registers it under. `--source-provider` skips the question, and hooks can read the same choice from `PROOFLINE_SOURCE_PROVIDER`. When no provider matches, the command fails and names both settings. A connected private Git repository can use `proofline review --source-provider git --range BASE..HEAD` to request a review of two pushed commits.

`proofline review --range BASE..HEAD --fail-on serious` exits 3 when a complete review has an unresolved finding at or above the threshold. PR reviews use the server’s effective open-item counts; other reviews count unresolved findings, including those a partial code assessment recorded. Incomplete and unavailable results retain their nonzero exits. `--fail-on` cannot be combined with `--no-wait`.

At a terminal, `proofline review` and the installed Git hooks print the code result as `Code-only:` and each environment's result as `Environment check NAME:`, each with its status, any gap and its findings. When the server reports environment coverage, the review summary also prints `Environment checks: checked`, `not checked` or `unknown`; a server that does not report it prints no such line.

`proofline findings --editor` prints the editor result, `proofline.editor-result.v1`, that the VS Code and JetBrains extensions read. The command reads the review under the same completeness and location rules as the terminal, `--json` and SARIF outputs, and exits with the same status. The result holds the reviewed head, the provider's current head, the repository's recorded source provider, the review's subjects, environment coverage, one line per incomplete environment or code assessment, and each finding with its evidence and the lines it marks at the reviewed head. It leaves out the API document, which `--json` prints.

In GitHub Actions, `proofline ci review --annotations` prints unresolved findings as workflow annotations at verified cited lines. Findings without a verified head location appear on the job. The review link contains the full result.

Verify is in private beta. An organization administrator can [request access](#request-private-beta-access). Until the organization is admitted, Proofline records no checks for the organization's deploys, and `proofline ci deploy` mentions the beta when it finds no checked deploy.

Without `PROOFLINE_TOKEN`, `proofline ci deploy` reads with the job's identity: the GitHub Actions OIDC token in a job that grants `permissions: id-token: write`, or in a GitLab CI job on GitLab.com or a self-managed GitLab, the job's `PROOFLINE_ID_TOKEN`, declared as in [PostgreSQL catalog snapshots](#postgresql-catalog-snapshots). Either exchanges for a one-hour `reviews:read` credential restricted to the job's repository or project, which the wait renews. A GitLab CI job without that token, or with one for another origin, exits 1 and names the `id_tokens` entry to add. Elsewhere the command uses `PROOFLINE_TOKEN` or the stored sign-in. A GitLab job reads the deploys Proofline recorded for its commit, such as a CodePipeline or Amplify run selected with `--aws-run`.

For a CodePipeline execution or Amplify job, run `proofline ci deploy --commit SHA --aws-run ID` in a later pipeline. Add `--environment-id UUID` to select its Proofline environment. The output names the AWS provider and run ID. Proofline records successful CodePipeline executions and failed, stopped or cancelled ones it ties to the ECS rollout that served the commit. A reader inside a still-running execution finds no matching deploy, waits until its timeout and exits 2. On a GitHub `workflow_run` event, an explicit `--aws-run` disables the default Actions run and attempt filters.

Outside a `workflow_run` event, name the deploy with `--github-environment`, `--environment-id`, `--aws-run`, `--deployment` or `--run`. When Proofline records one GitHub deploy in several Proofline environments, add `--environment-id` to select the intended copy.

`proofline ci deploy --github-environment production --until 1h` waits until Proofline has recorded the selected deploys' checks through the hour check, then exits 0 when each recorded `HEALTHY` with no gap, 3 when a deploy failed or regressed, and 2 when the result is not established, including when a deploy reads a state this CLI version does not know. After a read that answered, the wait keeps reading through a read that fails in transport, times out or gets a 5xx answer, and exits 4 after five such failures in a row, naming the last error; the first read and a refusal end it at once. The default deadline for `--until landing`, `--until 20m` and `--until 1h` starts at 30 minutes and extends to the latest due time among selected deploys whose check can still be recorded. `--until 1d` requires `--timeout`. `--environment-id` (the Proofline environment's UUID, the `environment_id` that `--json` prints for each deploy), `--github-environment` (the GitHub Environment name), `--task`, `--deployment` (the ID of the GitHub deployment a pipeline created), `--run` and `--attempt` select the deploy, and on a `workflow_run` event the commit, `--run` and `--attempt` default to the completed run's. When `--run` defaults to a completed run that did not succeed, the command waits at most 5 minutes for a deploy from that run, then exits 2 with a last line that names the run's conclusion and says it recorded no deploy; a deploy the run did record gets the usual wait for its check. `--json` prints the response. Each deploy prints one line per check. A deploy that rolled the environment back to an earlier commit first prints a `rollback` line with the page of the deploy it restores, when Proofline recorded one, and the pages of the deploys it rolled back. A deploy whose newest check found its service serving an earlier deploy again first prints a `rolled back` line, and stops printing it once a later check finds none; with `--json` the response carries it as `rolled_back`. A regressed deploy that a later rollback deploy of the same task rolled back within 30 days first prints a `rolled back by the deploy of <page or landing>` line naming that rollback deploy's page, or its landing time when no page opens in that environment; with `--json` the response carries it as `rolled_back_by`. Any of these lines can appear together for one deploy. A rollback's exit code comes from its checks like any other deploy's; none of these lines changes it or means the rollback fixed anything. A deploy whose deploy checks ended without recording the `--until` check ends the wait at once with exit 2, and the last line names the check and the deploy's page; a check that is overdue while the checks still run keeps the wait going until the timeout.

## Whole-repository reviews

Whole-repository reviews are part of the Scheduled scans private beta. An organization administrator can [request access](#request-private-beta-access) for **Scheduled scans**. Until the organization is admitted, the server refuses the request and the command prints these instructions. The `scans:request` scope only permits the request, so a sign-in or `proofline status` that lists it does not show that the organization is admitted.

Proofline cannot analyze a whole-repository review's files yet. An accepted review reads the repository's files at its commit but analyzes none of them, so a whole-repository review of a repository with files ends `FAILED` or `INCOMPLETE` with no findings, and the command exits 2. That empty finding list says nothing about the code.

`proofline scan --ref main --budget 200` requests a whole-repository review at one commit, not a pull request's change. GitHub resolves the ref once, when the request arrives, and the review records that commit; `--commit SHA` names an exact full SHA instead, and you give one of the two. The command waits for the review and prints it like `proofline review`, while `--no-wait` prints its link and `--json` prints JSON.

`--budget` is required and has no default: it is the most credits the whole review may spend, capped by the organization's on-demand whole-repository review limit, and a limit of 0 turns on-demand whole-repository reviews off. Results stay in Proofline and are never posted to GitHub. The token needs `scans:request` and live GitHub write access to the repository. The default sign-in omits that scope, so run `proofline login --add-scope scans:request`, which keeps your other scopes. A sign-in that holds only `scans:request` and a repository restriction can request a whole-repository review, but cannot read the review it produces, so the command prints the review's link instead of waiting.

When the server refuses the request, the command prints the server's reason and exits 1. With the organization's limit at 0, it then asks you to have an organization administrator raise the on-demand whole-repository review limit in review settings. When GitHub does not show your account write access to the repository, it asks you to get that access from a repository administrator. Neither suggests signing in again, which cannot change either answer. A sign-in without `scans:request` still gets the `proofline login --add-scope scans:request` command above, and one whose repositories exclude this one is told to check the token's repositories.

The CLI prints the request ID before it sends anything and never repeats the request. When the outcome is unknown (the connection failed, the server failed, or its answer was unreadable) the command exits 4; repeat it with `--request-id ID` to read the first resolution instead of paying for a second review. If GitHub cannot resolve the ref, nothing starts and nothing is spent, but repeating that ID returns the same answer, so omit `--request-id` to ask again; with `--json` the resolution is still printed. Other exit codes match `proofline review`: 0 for a complete result, 2 for an incomplete or unfinished one and 1 for a refusal or error.

## Fix verification and agent sessions

Finding and fix re-checks, including `--list`, are in the Fixes private beta (`beta-fixes`).
The same beta covers `fix context`, `fix verify`, `fix status`, `fix-prompt` and vendor `session` commands.
An organization administrator can [request access](#request-private-beta-access).
Until the organization is admitted, the server refuses those requests and the CLI
prints that guidance and exits 1. Every organization can re-check evidence in the console.

Use `proofline recheck finding FINDING_ID --commit FULL_PUSHED_SHA`
or `proofline recheck fix FIX_APPLICATION_ID` to request a re-check and see its recorded result.
Use `--list` to read the subject's recent re-checks. Requests need `reviews:request` and GitHub
write access to the repository. Listing needs `reviews:read`.
At a terminal, a request prints the re-check's state, the commit it checks, its result, when it was
requested and the console link of the record that decides it: a finding re-check's review, or a
settled fix re-check's investigation. A pending fix re-check has no link yet. `--list` prints one
row per re-check, newest first. Add `--json`, or pipe the output, to get the JSON document instead.
When the server finds no finding or fix with that ID that the token can read, the command says it
found no such finding or fix to re-check and exits 1.

`review` and `findings` print each finding’s ID in text output for use with `fix context`, `fix-prompt`, and `review --verify`. At a terminal, a finding that cites review rules also prints one `rule:` line per cited rule key, ending `(blocks merge)` when any cited revision of that key fails the Proofline check.

```sh
proofline fix list --repo owner/repository --pr 42
proofline fix context FINDING_ID
proofline fix verify --review REVIEW_ID --findings FINDING_ID --commit FULL_PUSHED_SHA
proofline fix status REQUEST_ID
```

At a terminal, `fix list` shows the live head and one row per open finding that Proofline can re-verify. Rows show each finding's severity, kind, title and ID. The list also reports availability, assessment gaps and truncation. Use `--json` for the full tool result. Piped output is always JSON.

`fix context` reads captured source excerpts and untrusted remediation. `fix verify` requests re-verification of 1 to 20 distinct findings from one review at the exact commit you pushed. The server confirms that the commit is the live head, and optional `--note` accepts 1 to 2,000 characters. The command makes one attempt; after an ambiguous failure, inspect the review before requesting again.

`review --verify` names findings in a patch review that runs no assessment. Each local outcome is `PENDING` until the review ends, then `NOT_VERIFIED`. If a finding has a kept check, `fix context` and `review --verify` give its command and last result. Read the command from `fix context` to run the check against your fix before pushing.

These `fix` commands return MCP tool results as JSON, and `isError: true` exits nonzero. A successful read is not a verdict: `PENDING`, `UNAVAILABLE`, and `NOT_VERIFIED` retain their meaning. Only the server's recorded re-verification establishes a fix. Reads require `reviews:read`, while verification also requires `reviews:request` and current repository write access.

`proofline session prompt FINDING_ID` returns the protected prompt and eligible connections. After reviewing it, run `proofline session start FINDING_ID --connection-id UUID --prompt-digest DIGEST`. This command starts once and can incur vendor charges. `proofline session get SESSION_ID` reads status, and `proofline session list FINDING_ID` lists the finding's recorded sessions, such as after a start whose answer was lost. These commands require a personal token with `agent_sessions:start`; device sign-in cannot grant this authority.

## Knowledge

```sh
proofline ask --repo owner/name 'Where is authentication enforced?'
proofline ask --repo owner/name --commit FULL_COMMIT_SHA 'Where is authentication enforced?'
proofline architecture ENVIRONMENT_ID
```

When a code question omits `--commit`, Proofline uses the SHA from the newest
usable navigation index for that repository in your organization. To ask about
a specific commit, pass its full SHA with `--commit`. Proofline needs a usable
navigation index or a retained, completed wiki build for that repository at the
exact SHA.

Code questions use `ask_codebase`. On a terminal, a code answer prints its text, then each cited source as a path and line range, and the commit it was read at. On a terminal, `architecture` prints the document's status, each section's Markdown as plain text, and the document, snapshot and deployed commits it was published from. With `--json`, or when output is not a terminal, each of them prints the MCP tool result as JSON, including untrusted-text wrappers, citations, and `isError`. A refused tool prints that JSON result and exits nonzero. They use the same origin and credential as the MCP bridge and never retry a tool call. These MCP reads require `reviews:read` and `knowledge:read`. The hidden `wiki` commands remain for compatibility, but the hosted server refuses them as an unknown tool.

Environment investigations are in private beta. An organization administrator can [request access](#request-private-beta-access). Until the organization is admitted, the server refuses each environment question and the command prints that refusal and exits 1.

The `--commit` option selects code evidence only. To ask about a linked environment, select your organization and use a personal token with `investigations:request`. You must be a current member with GitHub read access to the repository.

```sh
proofline --org ORG_ID ask --repo owner/name 'production: why did checkout fail?'
```

Only you can read the private investigation. At a terminal, `ask` shows its status and any ranked changes, cited review records, telemetry windows, and evidence gaps. Use `--json` or pipe the output to get the full receipt. If the investigation is still running, repeat the same command on the same UTC day to see its progress or answer. Device credentials and the hosted MCP tool return a pointer for environment questions.

## Configuration

If you plan to change settings and read the effective document, add both `org:read` and `org:configure` to your sign-in. Approve both permissions in the browser as an organization administrator. A new login replaces the stored sign-in for this origin; `--add-scope` carries its scopes into the new one.

```sh
proofline login --add-scope org:read --add-scope org:configure
proofline config get --explain
```

For setup, `proofline init` requests the CLI scopes together. Approve hosted MCP separately in your agent.

```sh
proofline init
proofline config get
proofline config get --environment ENVIRONMENT_ID
proofline config get --repo owner/name
proofline config get --repo group/subgroup/name
proofline config get [--repo REPOSITORY_ID] --explain
proofline config get --repo owner/name --explain
proofline config get --repo owner/name --explain review_depth strictness
proofline config get --gcp-installer CONNECTION_ID --namespace NAMESPACE --namespace NAMESPACE
proofline config schema [KEY...] [--json]
proofline config overrides [KEY] [--json]
proofline config operations --area REPOSITORY_REVIEW_SETTINGS --subject repository
proofline config operations --agent-access console_only
proofline config describe OPERATION --param repo_id=REPOSITORY_ID
proofline config propose change.json
proofline config apply CHANGE_ID
PROOFLINE_TOKEN=ENTERPRISE_READ_GRANT proofline config get --enterprise ENTERPRISE_ID [--explain] [--json]
proofline config plan --file change.yaml [--repo REPOSITORY_ID] [--method put|patch]
proofline config apply --file change.yaml --revision REVISION --idempotency-key UUID [--repo REPOSITORY_ID] [--method put|patch]
proofline config set KEY JSON_VALUE --revision REVISION --idempotency-key UUID [--repo REPOSITORY_ID]
proofline config unset KEY [KEY...] --revision REVISION --idempotency-key UUID [--repo REPOSITORY_ID]
PROOFLINE_TOKEN=ENTERPRISE_CONFIGURE_GRANT proofline config plan --enterprise ENTERPRISE_ID --file change.yaml [--method put|patch]
```

### GitLab project access

To explain a selected project’s settings or list overrides across projects, you need `org:read` and the live GitLab access of the browser session that approved `setup:write` or `org:configure` for that client. Proofline checks that the project belongs to the connected group, that the person can still read it and that the token covers it.

To read settings and validate a draft, unset `PROOFLINE_TOKEN` if it overrides your stored sign-in. Approve both scopes in the browser, then use the full project path or replace it with the project's Proofline repository ID.

```sh
proofline login --add-scope org:read --add-scope org:configure
proofline config get --repo group/subgroup/name --explain
proofline config overrides strictness
```

A personal token cannot borrow a browser session's GitLab access. Without that delegation, a project lookup can return `not_found` and override pages can be empty even when projects have overrides. If the approving session ended, Proofline refuses the request. Sign in again and repeat the read. Check the grant and finish paging before concluding there are no visible overrides.

For hosted MCP, approve the scopes in the agent's own sign-in. Call `get_config` with `explain: true` and either `repository` for the full path or `repository_id` for the ID. For `list_config_overrides`, pass each `next_cursor` as `cursor` with the same organization and key, even after an empty page, until `next_cursor` is `null`.

### Reading settings and overrides

Before changing an organization default, run `proofline config overrides` to see which repositories override each setting. The command requires `org:read` and lists only repositories you can access. To check one setting, run `proofline config overrides strictness`. The terminal lists each key with its repository count, then the repository names and sources. A file source includes the path, line and abbreviated commit.

The CLI uses the same organization and sign-in for every page, even if you sign in to another account in a second shell. Proofline checks settings and access on each request, so changes during the read can affect the results. If Proofline refuses a request, the command stops without printing a partial list.

With `--json` or when you pipe the output, `items` contains groups with `key`, `count` and `repositories`. If you supply a key, `items` contains the matching repositories directly.

At a terminal, `config get` without `--explain`, with or without `--environment` or `--repo`, prints a summary: the organization, environment or repository it read, each environment with its status and delivery mechanism, each setup problem on one line with its repair command or link, and the pending changes with their approval links or apply commands. Each repair and apply command keeps a non-default `--base-url` and any `--org` or `PROOFLINE_ORGANIZATION_ID` the read used, so it reaches the same service and organization. When the read ran with `--ca-cert FILE`, each command also names that file with `--ca-cert`, as an absolute path quoted as one shell word, so it trusts the same corporate root; a bundle selected by `PROOFLINE_CA_CERT` stays in the environment instead. It says so in one line when there are no problems or nothing is pending, and ends by naming `--json`, which prints the complete document. When the service withheld a repository's effective settings, such as while its configuration file is not read or verified yet, the summary says the effective settings are unavailable with the service's explanation. For an error the service marks retryable, it adds the `config get --repo REPOSITORY_ID` command to retry. A repository Proofline lost access to says so once. In both cases the summary keeps the environments, any problems and pending changes, and omits the no-problems line, because an empty problem list then establishes nothing. A `--gcp-installer` read always prints JSON.

With `--repo`, `config get --explain` takes its file settings from the latest default-branch capture once Proofline verifies the file or its absence at that commit. If the capture is missing or verification fails, the command reports it as unavailable. For a setting sourced from the file, the terminal table shows the path, line and abbreviated capture commit. When the file sets a key that Proofline ignored, the setting keeps its effective value and real source, and an indented `ignored` row under it names the file line, the abbreviated commit and why: `.proofline.yaml:4 at 4b825dc642cb: locked by enterprise revision 4`, `the file cannot set this key`, or `line not recorded` when the capture has no line for the key, which then shows as `.proofline.yaml at 4b825dc642cb`. Named keys keep only their own `ignored` rows; `--json` prints the document's `ignored` list whole.

A pull request review has its own file evidence pinned to its merge base. The review's effective configuration receipt records the applied settings supported by the captured evidence. For where to look for the file used by a review, see [Inspect the active configuration](https://proofline.sh/help/repository-configuration/#inspect-the-active-configuration).

At a terminal, `config get --explain` prints a table and `config approval` prints the [approval status](#approval-status). The following commands summarize proposed changes.

- `plan` reports whether the plan is valid, each changed key with its old and new value, each refusal, and the approval categories that applying it would need. When the stored override and the value that takes effect move differently, the line shows both, as the service reports them: `review_drafts: override true -> unset, effective true -> false (inherits from defaults)` for a removal, or `review_drafts: override unset -> false, effective stays false` for an override equal to the inherited value. A key whose override and effective value move together prints one `old -> new` pair. A valid plan exits 0 even if there are no changes or applying it requires approval. A plan with refused keys exits 1 and still prints the plan. A key the repository's pinned file owns names the file's path, line and abbreviated pinned commit, as in `strictness: set in .proofline.yaml:3 at 4b825dc642cb`, so you edit the revision the service read rather than your checkout's; a locked key names the locking layer and its resource ID. When an older service omits part of the owner, the line names what it received. An HTTP problem also exits 1. A plan reply without a `diff` or `validation` list cannot say whether the plan is valid, so the CLI prints nothing on stdout, names the missing list on stderr and exits 1 in every output mode.
- `propose` names the change ID and operation, says whether an administrator must approve it, includes the approval link when needed, and prints the next command, `proofline --org ORGANIZATION_ID config apply CHANGE_ID`. The command names the proposal’s organization even when it came from your stored sign-in. It keeps the running CLI, any non-default `--base-url` and any `--ca-cert FILE` you supplied.
- `apply CHANGE_ID` prints the applied operation and its new revision, the approval link for a pending change, or the service's reason for rejecting or expiring a change.

With `--json` or when output goes to a pipe or file, these commands print the JSON document. If `plan` or `propose` receives an HTTP problem, it prints the problem document on stdout, reports the error on stderr and exits 1.

`get` without `--explain` or `--enterprise` and `apply CHANGE_ID` call the hosted MCP tools. The other commands call API v2. The two repository reads take different selectors and scopes:

- The plain read, `get --repo PATH`, calls the hosted `get_configuration` tool and needs `setup:write`. It takes the full repository path, including any subgroups, as in `owner/name` or `group/subgroup/name`. It refuses a repository ID before any request and tells you to add `--explain`.
- The explained read, `get --repo PATH --explain` or `get --repo REPOSITORY_ID --explain`, calls API v2 and needs `org:read`. It takes the same full path or the repository's Proofline UUID. Proofline checks live repository access for both selectors. GitHub and GitHub Enterprise Server use the installation. [GitLab project access](#gitlab-project-access) requires the approving session.

To read by ID, run `proofline config get --repo REPOSITORY_ID --explain`. A path is syntax only: the CLI accepts any depth, and whether a repository exists at that path depends on the providers your organization has connected.

`get --gcp-installer` reads the organization and generates that GKE connection's installer script for the namespaces you approved; give each with `--namespace`. It cannot be combined with `--environment` or `--repo`.

`get --explain` prints the effective settings document with the source of each value, for the organization or with `--repo` for one repository, including the keys its `.proofline.yaml` sets. It needs `org:read`. Name one or more keys with `--explain`, as in `config get --explain review_depth strictness`, to explain only those settings: the table keeps their rows, with each key's value, source and any file line and commit that owns edits, and `--json` keeps only their entries in the document's `explain` object. A key the read does not explain stops the command with exit status 1 and names the key on stderr, so a mistyped key is never silent. A key without `--explain` is refused. Without keys, `--explain` explains every setting. The same form filters `get --enterprise ENTERPRISE_ID --explain KEY`.

Run `proofline config schema` to list every setting or `proofline config schema review_depth sample_percent` to check specific keys before a change. The terminal table shows which layers can store each key, which the API can update and whether `.proofline.yaml` can set it. `none` under `API WRITES` means the API can’t update the key at any layer. `unknown` means the registry omitted that declaration. File eligibility grants no write permission. Use `config get --repo PATH --explain` to see which keys the file owns at the pinned commit. The table shows each type and its bounds or choices, including byte limits and limits measured after trimming. A dash means the table has no bound to show. For `scheduled_reviews`, `repository` under `API WRITES` means the API supports repository-level changes. You can read the schema without Scheduled scans admission. Planning a change or saving the list requires [Scheduled scans private beta access](#request-private-beta-access) and a browser session for one of the organization’s own administrators. The registry doesn’t report your access. With `--json` or redirected output, the command prints the registry document with the selected entries in `settings`, in registry order. An unknown key fails the command before it prints any settings.

`operations --agent-access` lists only the operations an agent applies (`apply`), an administrator approves in the browser (`approval`), or a person makes in the console (`console_only`); it combines with `--area` and `--subject`. In a terminal, `operations` prints a table with each operation's name, area, subject, sensitivity and agent access, or one line that names the filters when nothing matches. `describe` prints the operation's name and summary, its revision and current value when the response carries them, or the server's reason when it gives no current value, and each input field with its type and whether it is required. Add `--json`, or read the output in a pipe or script, for the API document.

`get` without `--explain` needs `setup:write`, `get --explain` needs `org:read`, and `apply` needs `org:configure`. `schema`, `operations` and `describe` need `org:read`, and `describe` shows the current value and revision only with `org:configure`. `propose` needs `org:configure` with no repository restriction. `setup:write` and `org:configure` end when the approving browser session ends. `proofline status` reports whether they are active or ended.

For `get --explain`, `approval`, `schema`, `operations`, `describe`, `overrides`, `plan`, `propose`, `set` and `apply --file` against an organization or repository, a missing-scope refusal names the scopes to request. If you use a stored sign-in, run the suggested `proofline login --add-scope` command. It keeps any non-default `--base-url` and repeats `--add-scope` when it needs both scopes for `describe`. For `get --explain`, `schema`, `operations`, `describe`, `propose` and `overrides`, including a refusal on a later `overrides` page, the command also keeps the `--org` and the `--ca-cert FILE` you gave, as an absolute path quoted as one shell word, so the login trusts the same corporate root. A refusal that a new sign-in cannot fix, such as a repository-restricted credential, prints no login command. If you use `PROOFLINE_TOKEN`, replace it with a token that has the named scopes or unset it before running the suggested login command.

The plain `get`, including a `--gcp-installer` read, and `apply CHANGE_ID` call hosted MCP tools. When they find no sign-in, Proofline refuses the sign-in or a tool reports a missing scope, the CLI names `proofline init`. When the stored MCP sign-in is missing or belongs to another organization, it names `proofline login --mcp --org ORGANIZATION_ID`. Each command keeps a non-default `--base-url`, names the organization once and adds the `--ca-cert FILE` you gave as an absolute path quoted as one shell word. When the first `proofline` on `PATH` is another binary, the command starts with the full path of the one that ran. A recovery hint sends no further request.

When a hosted `setup` or `config` tool reports that the browser sign-in has ended, the CLI prints the server's message and the setup sign-in command above on the next line, both on standard error. If a stored sign-in includes either setup scope, `proofline status` also names that command when the token has expired or the server rejects it as invalid.

`config propose` checks the change file and submits it with the same sign-in and organization, even if you switch accounts in another shell. If Proofline refuses the proposal, the CLI stops without retrying. With `PROOFLINE_TOKEN`, specify the organization with `--org` or `PROOFLINE_ORGANIZATION_ID` even if the file names it.

The change file is a JSON object with `operation`, `parameters` and `input`, plus optional `expected_revision` from `describe` and `cited_files`. Each citation names a `repository_id`, full `commit_sha` and repository-relative `path`. Omit `input` for an operation without a body. `propose` adds a fresh `request_id` on each invocation. Use `--json` to read the diff and change ID together. A sensitive proposal also includes its browser approval link. An optional top-level `organization_id` must be a UUID matching the selected organization; a conflicting or invalid value is refused before any request. A file that repeats a member name within one object, at any depth, is also refused before any request, with the member and its line. The file stays unchanged. Proposing applies nothing and exits successfully when the server records it. After an uncertain response, check the pending changes before proposing again. At a terminal, `proofline config get` prints them under **Pending changes**. With `--json`, it prints the whole tool result, and the list sits at `structuredContent.data.configuration.pending_changes`, with `sensitive` and `ordinary` arrays. The list holds up to 20 of the newest sensitive changes still waiting for approval that you may see, with their approval links, and up to 20 ordinary proposals that `apply` can still apply, by change ID. A change missing from the list may still have been recorded. If you have an API v2 configuration approval ID, check it with [`config approval`](#approval-status) before proposing again. Otherwise check the proposal's browser approval link if you have it, or check the console's approval list.

`get --explain` reads organization configuration over API v2 instead of MCP. Add `--repo REPOSITORY_ID` or a full path such as `--repo group/subgroup/name` to read one repository through the same API. The repository ID is the stable Proofline UUID that `describe` takes as `repo_id`; it survives a rename. Reuse the combined sign-in above. For organization settings or a GitHub or GitHub Enterprise Server repository, sign in with `proofline login --add-scope org:read` or use a token with that scope. For a GitLab project, follow [GitLab project access](#gitlab-project-access). With `PROOFLINE_TOKEN`, specify `--org` or `PROOFLINE_ORGANIZATION_ID` or the command refuses before any request. It sends one request, prints the settings [as a table on a terminal](#reviews-history-and-reruns) or the API document as JSON, and never retries or falls back to MCP. A refusal keeps its diagnostic on stderr and exits nonzero. With `--json` or when stdout goes to a pipe or file, the CLI prints the API problem document on stdout if the server returned one. A repository name selects one match within the credential's repository grant. An unknown, ambiguous or unreadable name returns `not_found`.

`get --enterprise` reads one enterprise's configuration with the public API v2 operation `read_enterprise_config` instead of MCP. Enterprise configuration requires the Enterprise IAM private beta (`beta-enterprise-iam`); an organization administrator can [request access](#request-private-beta-access). At a terminal, it prints the enterprise's revision and one row per setting the enterprise saves or locks, with the key, its value and whether organizations inherit it locked; it reads with `explain=true` because only that form names locks. If the response lacks an `explain` object, the command reports the error and exits nonzero before printing the table. An empty `explain` object is valid. An enterprise that sets nothing prints one line saying so, and the view ends by naming `--explain` and `--json`. With `--json`, or when stdout is not a terminal, it prints the API document as JSON from the plain read: the settings saved in the enterprise document (`overrides`), the enterprise settings after those overrides apply to Proofline defaults (`effective`) and the body `revision`. With `--explain`, the document adds each value with its source and the owner of any lock, and a terminal shows it as the `--explain` table. It reads with an enterprise read grant, a `ple_` secret that an enterprise administrator issues in the console: open the enterprise from **Enterprises** in the account menu, choose **Script access**, and use the **API grants** section. **Read only** access is enough for `get --enterprise`; `plan --enterprise` needs **Read and preview changes**. [Issue an enterprise API grant](https://proofline.sh/help/issue-an-enterprise-read-grant) walks through both. Set the secret as `PROOFLINE_TOKEN`. A stored sign-in belongs to one organization and cannot read an enterprise. The command takes no organization, repository or environment: `--org`, `PROOFLINE_ORGANIZATION_ID`, `--repo`, `--environment` and `--gcp-installer` are refused before any request. It sends one request and never retries it. A refusal, such as an enterprise the grant does not cover, an expired or revoked grant, or an unavailable service, reports the server's problem type on stderr and exits nonzero. With `--json` or when stdout goes to a pipe or file, the CLI also prints the API problem document on stdout, with or without `--explain`.

`plan --file PATH` previews changes to the selected organization's settings. Add `--repo REPOSITORY_ID` for one repository. It sends one request. Use `--json` to read the full plan. Use a stored sign-in with `org:configure`, or supply `PROOFLINE_TOKEN` and its organization with `--org` or `PROOFLINE_ORGANIZATION_ID`. `plan` and `apply` refuse a JSON file that repeats a member name within one object, at any depth, before any request, and name the file, the member and its line; JSON would otherwise keep only the last value. Merge the repeated members into one. A name used once in each of several objects is fine.

`apply --file PATH` submits the same JSON or YAML file to the same target. Use the same `--method` you planned with. PATCH is the default and takes a `set` map, an `unset` list, or both. PUT takes the complete override map as top-level keys and removes overrides omitted from the file. `set KEY JSON_VALUE` submits a PATCH with one key. Pass a JSON value, including its JSON quotes for a string, as in `proofline config set strictness '"HIGH"' --revision REVISION --idempotency-key UUID`. A value that repeats a member name within one object is refused before any request. `unset KEY [KEY...]` submits a PATCH whose `unset` list holds those keys, so each inherits its value again.

Both writes need `org:configure`, the unquoted `revision` from the reviewed plan, and a UUID you supply for the request. They send one conditional request. If the response is lost, resend the same target, method, input, revision and UUID. Use a new UUID for a different request.

On success the CLI prints the saved revision. If the service requires approval, it prints the approval link and categories and exits with status 2. Open the link as an administrator to review the change. With `--json` or piped output, the CLI prints the receipt or the approval problem as JSON. Validation, ownership and stale-revision refusals report the server's problem type on standard error and exit with status 1. After a stale revision, make a new plan before submitting the change.

Pass `--json` explicitly to print an ownership refusal on standard output as one JSON object with `type`, `key` and `owner`. For `urn:proofline:api:v2:key_owned_by_file`, `owner` gives the file's `path`, pinned `commit_sha` and `line`. For `urn:proofline:api:v2:key_locked`, it gives the locking `layer` and `resource_id`.

When a PATCH adds an ID to `allowed_bot_app_ids` for an organization or repository, include the App's ID and public slug in `filter_bot_apps` alongside `set` at the top level of the file. Use the same file for `plan --file` and `apply --file`.

```yaml
set:
  allowed_bot_app_ids: [17]
filter_bot_apps:
  - app_id: 17
    slug: build
```

`plan --enterprise` previews a change to one enterprise's settings or locks with the public API v2 operation `plan_enterprise_configuration` and writes nothing. The file holds the request input as one JSON or YAML object. With `--method patch`, the default, use `set` to assign values and `unset` to remove overrides. Omit `locks` to keep the current locks, or supply the full list of keys to lock.

With `--method put`, list the complete set of enterprise overrides as top-level keys, with an optional `locks` list alongside them. For example, this replacement sets and locks `strictness`.

```yaml
strictness: HIGH
locks:
  - strictness
```

The replacement removes any overrides omitted from the file. Omitting `locks` clears all current locks in the preview.

With `--json`, the command prints the full plan, including the revision it planned against, the redacted diff, each key's validation and the approval category each change would need. Planning needs an enterprise grant issued with the `org:configure` scope, set as `PROOFLINE_TOKEN`. Like `get --enterprise`, it takes no organization, repository or environment and refuses `--org` and `PROOFLINE_ORGANIZATION_ID` before any request. It also refuses an unreadable file or a file that does not contain a single object. It sends one request and never retries it. A refusal, such as a read-only grant, another enterprise, an expired or revoked grant, or invalid input, prints the server's problem type and exits nonzero.

`apply CHANGE_ID` sends the change ID and selected organization. A change awaiting approval exits with status 2. Its JSON result includes `applied: false`, the reason and the approval link. An administrator must open that link and approve the exact diff in a fresh browser session. A rejected or expired change, and a server refusal such as a stale revision or another organization's resource, exit with status 1. The CLI accepts MCP frames up to 262,144 bytes. The stdio bridge can renew a Clerk sign-in and resend a request once after HTTP 401. A timeout leaves the outcome unknown and ends that request.

### Check the configuration file

```sh
proofline doctor
proofline doctor --json
proofline doctor --repo owner/name
```

`proofline doctor` names each invalid key in the checkout's `.proofline.yaml` (or `.proofline.yml`) before you push it. It reads the file in the working tree at the root of the Git checkout that holds the current directory, committed or not, and sends it to the repository's API v2 validation route. The repository comes from `--repo`, which takes a connected repository name, clone URL or ID, or else from the `origin` remote; `--remote` names another remote.

The text output prints one line per error as `FILE:LINE: KEY: MESSAGE` and one line per notice as `FILE:LINE: notice: KEY: MESSAGE`, leaving out a line or key the server did not name. When the file has no errors, the last line is `FILE has no invalid keys.` When Proofline refuses the file without naming a key, the command prints `Proofline refused FILE without naming an invalid key.` With `--json`, the command prints one object instead: `file`, which is null when the checkout has no file; `status`, which is `VALID`, `INVALID` or `ABSENT`; and `errors` and `notices`, lists whose items hold `file`, `line`, `key` and `message`.

The command exits 0 when the file is valid, with or without notices, or absent, and 1 when Proofline refuses it, whether or not it lists errors. An answer that does not say the file is valid is no check: the command prints why on standard error and exits 1. A checkout without either file sends no request and needs no sign-in: the command says it checked nothing in this checkout. That result covers the working tree only. A review of a pull or merge request reads the file at its merge base, so a branch that deletes the file is still reviewed under the merge base's file. The message names the change as the checkout's provider does, from `--source-provider`, a host-qualified `--repo` or the remote's host in local git, and says "change" when none names a provider. The CLI also reports a file it cannot send without making a request, with status `INVALID` and exit 1: both names present, an entry that is not a regular file, a file larger than 64 KiB or one that is not UTF-8.

Validation by ID, full repository path or remote needs `org:read`. GitHub and GitHub Enterprise Server require current write access to the repository.

On GitLab, use the [project sign-in example](#gitlab-project-access) and run `proofline doctor --repo group/subgroup/name` in that project's checkout. The hosted MCP equivalent is `validate_repo_config`. Each client needs its own current browser approval for `org:configure` and GitLab Developer or higher access to the selected project. Approving only `setup:write` alongside `org:read` allows project reads but leaves draft validation unavailable.

With a remote, Proofline matches its provider, host and full path. For a hostname the CLI does not recognize, it uses the provider your organization registers the repository under. You can validate before Proofline captures the default branch. A repository-restricted token must cover that repository. An authorization refusal prints the server's detail to standard error and exits 1. When Proofline identifies a missing `org:read` scope, the CLI shows `proofline login --add-scope org:read`, with the `--base-url`, `--org` and `--ca-cert` the command was given and, when the first `proofline` on `PATH` is another binary, the full path of the one that ran. With `PROOFLINE_TOKEN`, it says to replace the token or unset it before that login. `config get --explain` words its missing-scope login the same way. If Proofline rejects the credential, renew your sign-in or replace `PROOFLINE_TOKEN`, whichever the CLI used. If Proofline reports missing repository write access, ask a repository administrator for it. If Proofline requires single sign-on, complete it in the Proofline console. An opaque 404 or a 403 with no specific cause gets no additional hint.

### Approval status

```sh
proofline config approval APPROVAL_ID [--wait SECONDS] [--enterprise ENTERPRISE_ID]
```

`config approval` reads an API v2 configuration approval. On a terminal it
prints the status, when it was decided or expires, the changed keys, the
approval categories and, for an organization, the approval's console link, in at
most five lines. `--json`, and any output that is not a terminal, prints the
JSON receipt instead, including the status, expiry and redacted changes. The
receipt does not name who decided. It needs `org:read`.
For an organization, use a stored sign-in or set `PROOFLINE_TOKEN` and select its
organization with `--org` or `PROOFLINE_ORGANIZATION_ID`. With `--enterprise`,
set `PROOFLINE_TOKEN` to that enterprise's `org:read` grant and omit both
organization selectors. Use the API v2 approval ID, which is distinct from the
change ID that the API v2 proposal from `config propose` returns.

If your organization sign-in is missing, expires or lacks `org:read`, the
suggested login command uses the same CLI and service. It includes the
organization you selected or the one recorded in your sign-in. An explicit
`--ca-cert FILE` stays in the command as an absolute path quoted for the shell.
If you set `PROOFLINE_CA_CERT`, keep it set in that shell. The same advice
applies if a read fails during `--wait`.

Without `--wait`, the command reads once and exits `0` if it receives a receipt,
regardless of the status. With `--wait`, it reads again while the approval is
pending and prints the last receipt unless the read fails. The exit code reports
the outcome.

- `0` means the change was applied.
- `2` means the last receipt was still pending when the wait ended.
- `3` means the approval was rejected, expired or has an unrecognized status.
- `1` means a read failed or no receipt arrived before the deadline.

The organization API reports `pending` or `expired`. The enterprise API can
also report `applied` or `rejected`.

### Repositories

```sh
proofline repos list [--search TEXT] [--reviewed true|false] [--limit N] [--cursor NEXT_CURSOR] [--json]
```

`repos list` needs `org:read`. It prints one page of the linked repositories
the caller can read, in repository ID order: each repository's full name,
whether reviews are enabled and its repository ID. `--search` matches a
substring of the full name, ignoring case, and `--reviewed` keeps the
repositories whose reviews are enabled or disabled. A page with more after it
ends with the cursor: pass it to `--cursor` with the same filters, also after
a short or empty page. Use `--json` to print the API response, which adds each
repository's overridden settings.

### Notification defaults

```sh
proofline notifications defaults get [--json]
proofline notifications defaults set KIND on|off|clear --revision REVISION [--idempotency-key UUID] [--json]
```

An organization administrator reads and changes the inbox defaults that apply
to members who made no choice of their own. `get` needs `org:read`. It prints
each notification kind, whether it reaches the inbox and whether that comes
from the organization's default or the catalog's, then the defaults' revision.
`set` needs `org:configure` and changes one kind: `on` or `off` sets the
organization's default and `clear` removes it so the catalog's default applies
again. Pass the revision `get` printed. When the defaults changed since that
read, the command saves nothing, exits `1` with `revision_mismatch` and asks
you to read again. Each `set` sends a new request ID; pass a previous one to
`--idempotency-key` to repeat that attempt without a second change. A refusal
names the service's problem code. Use `--json` to print the API response.

### Connections

```sh
proofline connections list [--kind code|messages|clouds|errors|tickets] [--json]
```

`connections list` needs `org:read` and access to the whole organization. It
shows each connection's group, provider, state, account and ID, along with the
reason for any connection that needs attention. An available provider with no
account appears as `not_connected`. `--kind` lists one group, such as `messages`
for Slack or `clouds` for AWS, Google Cloud and Azure. Use `--json` to print the
API response; with `--kind` it keeps the response's shape and only that group's
items.

Use `proofline connect aws`, `proofline connect gcp` or `proofline connect azure`
with `org:configure` to propose a cloud connection. Without `--wait`, the command
submits the proposal once and reports its current state. `proofline env create`
and `proofline env bind` also submit once and use the same exit codes.

To check the same proposal again, repeat the command with the original inputs
and `--idempotency-key UUID`. With `--json`, standard output contains the service
response. Use `change.request_id` for the UUID.

- Exit 0 means Proofline applied the proposal. Verify cloud access
  separately with `proofline connect verify`, then check Kian inventory sync
  with `proofline env status ENVIRONMENT_ID --wait`.
- Exit 2 means the proposal is pending. Give the browser link to an
  administrator for approval.
- Exit 1 means the proposal was rejected or expired, or the request failed.
  The command reports the reason on standard error. A rejected or expired
  proposal can no longer be approved.

For cloud connections, add `--wait [SECONDS]` to follow the proposal for up
to 300 seconds by default. The command prints the browser link to standard
error while it waits. Every 5 seconds (or the interval you set with
`--interval SECONDS`), it repeats the original proposal with the same request
ID and idempotency key. With `--json`, standard output contains the last
proposal, including `change.state` and `applied`.

If the service returns a Settings approval ID, the command follows that
[approval](#approval-status) with `org:read` instead of repeating the proposal.
If the read needs a new sign-in, the suggested login keeps the same CLI,
service, organization and explicit `--ca-cert` file. Replace or unset
`PROOFLINE_TOKEN` first if you used it.

```sh
proofline connect verify CONNECTION_ID --provider aws|gcp|azure [--idempotency-key UUID] [--json]
```

`connect verify` proposes verifying a recorded AWS, GCP or Azure connection.
Take the ID from `connections list`. The command needs `org:configure` and access
to the whole organization, and uses the stored sign-in or `PROOFLINE_TOKEN` with
`--org` or `PROOFLINE_ORGANIZATION_ID`. It sends one request with a new request
ID, or with the one you pass to `--idempotency-key`, and contacts no provider. An administrator approves the verification in the
browser at the link the command prints. The command reports a verification
result only when Proofline returns one. Connection verification reaches
organizations as Proofline rolls it out; until then the request is refused as
not found.

- `0` means Proofline returned a verification result.
- `2` means the verification waits for an administrator's approval.
- `1` means the request was refused or failed. The error names the service's
  problem type, such as `request_id_conflict`, `invalid_request` or `not_found`.

When Proofline may have received a `connect verify` or `disconnect` request but
its answer never arrived, because the connection failed, the service answered
with a 5xx status or the answer could not be read, the command exits `1` and
its hint names the request's idempotency key. Rerun the same command with that
`--idempotency-key` to read the outcome of the same proposal instead of creating
a second one. A changed connection, provider or input takes a fresh key; reusing
a key for a different request is refused with `request_id_conflict`. With
`--json` the hint goes to stderr and stdout stays empty.

Use a recorded connection ID and its provider to request removal. Slack takes
the shared installation ID. Sign in with `proofline login --add-scope org:configure`
or use an unrestricted organization token with that scope. Your organization
must have API v2 connection proposals enabled.

```sh
proofline disconnect CONNECTION_ID --provider gcp
proofline disconnect CONNECTION_ID --provider aws --confirmation RESOURCE_NAME --provider-cleanup-acknowledged
```

The supported providers are `aws`, `gcp`, `azure`, `slack` and `sentry`.
Connecting Slack needs the Slack private beta (`beta-slack`), and connecting
Sentry needs the Investigations private beta (`beta-investigations`). Removing
a saved Slack or Sentry connection needs neither: an organization outside
those betas, or one whose admission ended, removes it with the same scope,
API v2 rollout and administrator approval as any other connection. For AWS,
use the resource name from the removal preview and acknowledge that you remove
the role in AWS. A pending proposal prints its approval link, categories and
idempotency key and exits `2`. To retrieve an approved removal receipt, run the
same request with its `--idempotency-key`. A completed removal exits `0`. At a terminal it prints one line naming the
provider and connection; with `--json`, or when stdout is not a terminal, it
prints the JSON receipt. A refusal or request failure exits `1`. The command sends one request
per invocation.

### Environment repositories

`proofline env create --name NAME` and `proofline env bind ENVIRONMENT_ID` accept
`--repo` with a full path such as `acme/api` or `group/team/api`, or a repository
UUID. Both commands need `org:configure`. A path also needs `org:read`.

The CLI searches up to 100 pages for each path. It proposes a change only
when the search finishes and exactly one repository you can read matches the
full path, ignoring case. If the path is ambiguous or the search cannot finish,
use the repository UUID from `proofline repos list` to skip the search.

On `env bind`, supplying `--repo` replaces the repository bindings. Repeat
`--repo` for every repository to keep. Omit it to leave repositories unchanged
when updating connections. If an administrator must approve the proposal,
the command prints the browser link and exits 2.

### Environment sync status

`proofline env status ENVIRONMENT_ID` reads the latest Kian inventory sync
status once. Add `--wait` to poll until Kian records a qualified `COMPLETE`
receipt, the sync fails, or the wait times out. Neither command starts a sync.

The wait keeps the organization and sign-in it started with, even if you
sign in again. Proofline checks access on every read. If access is denied,
the command exits 1. Run the command again to use the new sign-in.

## Notifications and follows

```sh
proofline notifications get [--json]
proofline notifications set --revision REVISION --kind KIND --channel inbox|email --enabled on|off|default [--idempotency-key UUID] [--json]
proofline notifications set --revision REVISION --email ADDRESS | --no-email [--idempotency-key UUID] [--json]
proofline follows list [--limit N] [--cursor NEXT_CURSOR] [--json]
proofline follows set SUBJECT --level participating|all-activity|ignore --revision REVISION | --new [--json]
```

These commands read and change only your own settings in the selected
organization. `notifications get` and `follows list` need `org:read`;
`notifications set` and `follows set` need `org:configure`. Each command sends
one API v2 request with the stored sign-in, or with `PROOFLINE_TOKEN` and
`--org` or `PROOFLINE_ORGANIZATION_ID`.

`notifications get` prints your email route, your verified addresses, each
notification kind's inbox and email choice and the settings' revision. A
choice marked `set` is your own; `default` in `--enabled` drops it so the
kind follows its default again. `notifications set` changes one choice, or
routes or removes this organization's email address, under the revision you
read. It sends a new request ID unless you pass `--idempotency-key`.

`notifications get`, `notifications defaults get` and the kinds that
`follows list` prints show the console label next to each of these keys:

- `LATENT_RISK_FOUND`: New problems, sent only in the Scheduled scans private beta.
- `DEPLOY_REGRESSION`: Deploy regressions, sent only in the Verify private beta.
- `INVESTIGATION_RESULT`: Alert investigations, sent only in the Investigations private beta.
- `FIX_OFFERED`: Fix pull requests ready for review, sent only in the Fixes private beta.
- `FIX_RECHECK_FAILED`: Fix re-checks that find the problem remains, sent only in the Fixes private beta.
- `WEEKLY_SUMMARY`: Weekly digest, which follows no private beta.

Pass the bare key to `--kind` or `defaults set`; `--json`
prints keys only. Outside a kind's private beta, the kind reads as
unavailable with its default off and delivers nothing, while a choice saved
earlier still reads as saved so you can turn it off. `notifications get` marks
a choice `unavailable` when it delivers nothing now, so `on (unavailable)` is a
saved or inherited choice that sends nothing until the kind is available
again. The digest is off until an organization administrator turns it on, reaches
administrators only, and a week with nothing to report sends nothing.

`follows list` prints one page of the repositories and environments you
follow, with each subject's level and revision. Every subject it does not
list on any of its pages is followed at `PARTICIPATING`. An empty page
reached with `--cursor` says that it holds no subscription, since the service
leaves out subjects you can no longer see; the overrides earlier pages listed
still apply. `follows set` takes a subject from the
list with its `--revision`, or `--new` for a subject the list does not return,
such as `repository:ID` or `environment:ID`.

Proofline validates every edit. A refusal exits `1` and names the service's
problem type and code, such as `invalid_request` or `revision_mismatch`. After
a `revision_mismatch`, read again and repeat the edit with the new revision.

## Organization and enterprise rules

To read an organization's stored rules, sign in with `proofline login --add-scope org:read`,
or set `PROOFLINE_TOKEN` to an organization token with that scope. With a token,
select its organization with `--org` or `PROOFLINE_ORGANIZATION_ID`. A stored
sign-in already selects its organization.

```sh
proofline rules list --org ORGANIZATION_ID
proofline rules list --org ORGANIZATION_ID --limit 10 --cursor NEXT_CURSOR
proofline rules get RULE_NAME --org ORGANIZATION_ID
```

When an enterprise rule shadows a listed organization rule, `shadowed_by` names
the linked enterprise. The named read returns the organization's stored rule.
An organization rule also carries `languages`: it applies to a file that
matches both its path globs and its languages, and an empty list sets no
condition of that kind. `rules get` prints them on a `Languages:` line, which
it leaves out for an enterprise rule and when an older service reports none.

To list the rules the organization inherits from its linked enterprise, use
`--inherited` with an organization-wide `org:read` grant.

```sh
proofline rules list --inherited --org ORGANIZATION_ID
```

Use an enterprise grant with `org:read` to read the markdown rules that
linked organizations inherit. Set the grant in `PROOFLINE_TOKEN` and leave
`PROOFLINE_ORGANIZATION_ID` unset.

```sh
proofline rules list --enterprise ENTERPRISE_ID --limit 10
proofline rules list --enterprise ENTERPRISE_ID --limit 10 --cursor NEXT_CURSOR
proofline rules get RULE_NAME --enterprise ENTERPRISE_ID
```

On a terminal, the list prints one row per rule in name order with its owner,
revision and whether it blocks merge, and ends with `More: --cursor CURSOR`
when another page follows. The named read prints the latest saved revision's
name, owner, revision, merge blocking and path patterns, then its markdown under
a heading that marks it as untrusted rule text. `--json` prints the API
document instead, and so does any run whose output is not a terminal: one page
with each rule's name, revision, markdown, path patterns and `blocks_merge`,
whose `next_cursor` you pass on the next call until it is null. Both commands
send one request. A refusal prints the API problem type and exits nonzero.

## Learnings

Proofline drafts learnings from replies to its findings and dismissed
findings, from similar findings your team decided the same way, from comments
repeated in the repository's review history and from investigations that
confirm which commit caused an incident. A thumbs-up or thumbs-down from a
repository writer can support a learning drafted from a reply or a dismissed
finding, but a reaction alone does not draft one. To read the queue, sign in with
`proofline login --add-scope org:read`, or set `PROOFLINE_TOKEN` to an organization
token with that scope and select its organization with `--org` or
`PROOFLINE_ORGANIZATION_ID`.

```sh
proofline learnings list --org ORGANIZATION_ID
proofline learnings list --org ORGANIZATION_ID --repository REPOSITORY_ID
proofline learnings list --org ORGANIZATION_ID --status proposed
proofline learnings list --org ORGANIZATION_ID --limit 20 --cursor NEXT_CURSOR
```

The list prints one page, as a table on a terminal or as JSON with `--json`
or in a pipe: organization learnings first, then repository
learnings by repository ID. Each learning has its sentence, scope, `status`
(`proposed`, `approved`, `declined` or `retired`), `last_confirmed_at`
and up to 50 evidence references. Each reference has its `kind` and
`source_id`, plus `url` and `label` when you can open the cited source.
An approved repository learning with a readable `review_md_move` prints the
`REVIEW.md` pull request link below its row on a terminal. The line reports
when the pull request is pending or failed. JSON includes the move `id`,
`status` and `pull_request_url` once recorded.

A proposed repository learning whose approval returned to the queue also
carries `returned`. Its `reason` is `pull_request_closed` when the
`REVIEW.md` pull request closed without merging and `not_opened` when
Proofline could not open it. When Proofline recorded a cause the writer can
fix, `failure` holds that fixed sentence; it is absent otherwise. Fix the
named cause before you request approval again, or the next pull request
fails the same way; [Approve a repository learning](https://proofline.sh/help/approve-learnings#approve-a-repository-learning)
lists each sentence and its fix.
On a terminal, such a learning's status names the reason, and a recorded
cause prints on the line below it as `Fix before approving again: …`.
The page also carries `reviews_read_review_md`. When it is `false`, the
organization's guideline reads are off: reviews read no `REVIEW.md`, so an
approved learning has no effect until they are turned back on
([Include repository guidelines](https://proofline.sh/help/include-repository-guidelines/)).
`--repository` lists one repository's learnings, and `--status proposed` lists
only those waiting for a decision; keep the same filters when you pass
`next_cursor` on the next call, until the value is null. A token limited
to some repositories sees only theirs. The command sends one request. A
refusal prints the API error, including its problem type when present, and
exits nonzero. If repository access checks cannot complete a page, narrow
the read with `--repository`.

For a repository learning, request the confirmation link for the action you
want the writer to take. The caller needs the `org:read` grant for
`request_learning_decision_handoff` and access to the repository. A refusal
prints the server's problem text and exits nonzero.

```sh
proofline learnings approve LEARNING_ID --org ORGANIZATION_ID
proofline learnings decline LEARNING_ID --org ORGANIZATION_ID
```

Each command prints the returned URL after one request. The repository writer
opens it, checks the repository, proposed sentence and action, and submits the
decision in the browser. Confirming approval requests a pull request against
`REVIEW.md`, and the page then shows a link to that pull request once it opens,
or the reason it could not open. Confirming a decline records the decision.
Standard error names a learning that can no longer be decided (`learning_state`
is `APPROVED`, `DECLINED`, `RETIRED` or `EXPIRED`), and the page offers no
decision for it. For `approve` on an open learning whose earlier approval
returned, it says whether the last `REVIEW.md` pull request closed unmerged
or could not be opened, followed by any recorded cause as
`Fix before approving again: …` on one line. For `approve`, it also says when `reviews_read_review_md` is
`false`: reviews read no `REVIEW.md` until an administrator turns guideline
reads on. Standard output stays the URL alone. A refusal prints the problem
type and exits nonzero.

## Secrets

```sh
proofline secret set NAME --from-env VAR
proofline secret set NAME --from-file PATH
```

When you use `PROOFLINE_TOKEN`, pass `--org ORGANIZATION_ID` or set `PROOFLINE_ORGANIZATION_ID`. A stored sign-in uses the organization you approved at login.

`secret set` stores a value under a name, replacing any earlier value of that name. Configuration refers to the secret by name, and no command reads the value back. The value comes from an environment variable or a file, never from an argument, so it stays out of shell history and the process list. A file must be UTF-8 text; one trailing line ending is dropped. A name starts with a letter and continues with letters, digits, `_` or `-`, up to 64 characters. The value is 1 to 32,768 bytes. On success, the command prints only the name. It needs `org:configure`.

## Coverage uploads and analytics exports

Coverage uploads and analytics exports are in private beta (`beta-pr-automation`). An organization administrator can [request access](#request-private-beta-access). Until the organization is admitted, the server refuses those requests (`private_beta_required`) and the CLI prints that guidance and exits 1.

Upload reports your CI produced for an exact commit:

```sh
proofline --org "$PROOFLINE_ORGANIZATION_ID" coverage upload \
  --repository-id "$PROOFLINE_REPOSITORY_ID" \
  --commit "$TESTED_COMMIT_SHA" --report coverage/lcov.info --json
```

Set `PROOFLINE_TOKEN` to a repository-restricted token with `coverage:write`. The token holder needs current GitHub write access to the repository. Uploads accept LCOV, Cobertura XML, JaCoCo XML, and Go cover profiles. Repeat `--report` for up to 50 UTF-8 files with distinct report names, and the JSON body cannot exceed 30 MiB. Relative paths retain their directories, so `packages/a/lcov.info` and `packages/b/lcov.info` are distinct. Leading `./` is removed, relative paths cannot contain `..`, and absolute paths use only the file name.

The command sends the exact 40-character lowercase SHA supplied by CI and does not resolve a branch or run tests. An identical upload returns the recorded report. Upload success records evidence; the server evaluates the coverage check separately.

`proofline export reviews --from 2026-10-01T00:00:00Z --to 2026-10-25T00:00:00Z --format csv` writes one export page to stdout and requires `analytics:read`. The datasets are `reviews`, `findings`, `finding_outcomes`, `finding_validations`, and `spend`. The default format is NDJSON, while CSV repeats its header on every page. The settled horizon and optional next cursor go to stderr. Repeat with `--cursor` and the same window and `--group-by` to continue. A failed page exits nonzero; never treat partial output from several invocations as a complete export.

## PostgreSQL catalog snapshots

Migration checks can compare a pull request's migrations with your database's current shape. A CI job captures that shape and uploads it, so the database credential stays in your CI:

```yaml
permissions:
  id-token: write
steps:
  - run: proofline postgres-catalog upload --binding "$PROOFLINE_DATABASE_BINDING" --snapshot-out catalog.json
    env:
      PGHOST: ${{ vars.PGHOST }}
      PGDATABASE: ${{ vars.PGDATABASE }}
      PGUSER: ${{ vars.PGUSER }}
      PGPASSWORD: ${{ secrets.PGPASSWORD }}
```

The command runs a fixed, read-only query through `psql` in a repeatable-read transaction with a two-minute statement timeout. psql connects with the standard libpq environment, such as `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, `PGSSLMODE`, `PGSERVICE` or a Cloud SQL proxy, and the CLI accepts no connection string. The session sets its client encoding to UTF-8, so the snapshot keeps accented schema and table names even when `PGCLIENTENCODING` or a service chooses another encoding. Name another psql with `--psql PATH`. Both `capture` and `upload` stop psql if connecting and capturing take longer than three minutes, which leaves a minute to connect before the statement timeout. `--timeout SECONDS` changes that deadline, up to 600 seconds. When the deadline passes, the command reports the timeout and writes no snapshot or upload. The role needs only `CONNECT` and `USAGE` on the schemas: the query reads the system catalogs and statistics views, never table rows.

Pass `--expect-database NAME` to `capture` or `upload` when the job should capture a particular database. For example, `--expect-database orders` checks that `current_database()` is exactly `orders` in the same read-only transaction as the catalog query. A mismatch stops the command before it writes a snapshot or sends an upload. The check compares names only. Use your connection's server authentication to distinguish servers that host databases with the same name.

The snapshot holds schema names, tables, columns and their types, index and constraint structure, approximate row and byte counts, and connection limits. For sequences it captures only the schema and sequence names. It never reads counter values. It omits index expressions, partial-index predicates and check expressions, and records only that an index has an expression or a predicate. Snapshots larger than 4,000,000 bytes are refused. If psql fails, the CLI reports its exit status. It shows standard error with the value of `PGPASSWORD` replaced by `[redacted]` when the output is under 16 KiB. At 16 KiB or more, it omits standard error because the cutoff could split a password.

In GitLab CI, declare an ID token named `PROOFLINE_ID_TOKEN` whose audience is your Proofline origin followed by `/ci`:

```yaml
upload-catalog:
  id_tokens:
    PROOFLINE_ID_TOKEN:
      aud: https://app.proofline.sh/ci
  script:
    - proofline postgres-catalog upload --binding "$PROOFLINE_DATABASE_BINDING" --snapshot-out catalog.json
```

Set `PGHOST`, `PGUSER`, `PGPASSWORD` and the rest as masked CI/CD variables. A self-managed Proofline deployment uses its own origin, such as `https://proofline.example.com/ci`, and the GitLab instance must be the one connected to that deployment.

`upload` authenticates with the job's identity: the GitHub Actions OIDC token in a job that grants `permissions: id-token: write`, or the GitLab CI job's `PROOFLINE_ID_TOKEN`. Elsewhere, or when the job lacks that token or its audience names another origin, the command exits 1 before reading the database and names the setting the job needs. `--binding` names the database binding registered in Proofline. The command prints the upload ID that pins the snapshot, or with `--json` the whole response. It retries a network failure, HTTP 429 or a server error with the same snapshot, and a retry of the same job returns the same upload ID. `--snapshot-out FILE` keeps the uploaded bytes, for example as a CI artifact. `proofline postgres-catalog capture [--output FILE]` prints the snapshot without uploading it.

## Development and publishing

Build from source with `cargo build --locked --release`. `rustup` installs the pinned Rust toolchain. Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, and `cargo deny check` before submitting a pull request. Adding an API operation exposes a CLI command only when a command in `src/` declares and uses it.

GitHub Actions checks pull requests and `main`. Run `Release` on `main` with `publish=false` to build the Linux, macOS, and Windows archives. A `vX.Y.Z` tag equal to Cargo's version, or a `main` dispatch with `publish=true`, publishes the checked archives through the `release` environment. The commit must be on `main`.

The build jobs have no write credential. The publisher creates a GitHub draft to reserve the version and records artifact attestations. It then uploads the binaries and `SHA256SUMS` to the existing R2 download bucket and GitHub Releases. The bucket-scoped credential is the `CLI_RELEASE_R2_CREDENTIALS` environment secret, and `CLOUDFLARE_ACCOUNT_ID` is an environment variable. The publisher reserves R2 versions with a conditional write. Retry a failed publishing job with its original build artifacts; it verifies existing files, uploads missing ones, and advances the installer only after the archives match. Install and update URLs stay on `proofline.sh`.

### macOS signing

The Developer ID signing path uses the same Apple team and signing identifier (`proofline`) for Apple silicon and Intel. The script signs the bare executable with the hardened runtime and a secure timestamp. It sends a ZIP containing that executable to Apple's notary service and requires an accepted result before the workflow builds the release tarball. The tarball layout is unchanged. A bare executable cannot carry a stapled ticket, so Gatekeeper can look up the notarization ticket online.

The first Developer ID build looks for an existing sign-in when it has no signed keychain item for that origin. If you grant access, it creates a new item under the signed identity and then removes the old item. Denial leaves the old item in place. Items from releases that stored credentials separately may each need approval. Unsigned source builds use the old keychain item and do not read the new one.

## License

Licensed under Apache-2.0.
