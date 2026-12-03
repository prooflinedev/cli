# Checkpoint evidence

`proofline checkpoint verify` binds a milestone's declared acceptance jobs to one exact GitHub Actions workflow run attempt and commit. It reads existing metadata; it does not run project commands, dispatch or rerun workflows, fetch Git history, approve a deployment, or establish production safety.

The command supports one `github.com` repository, a trusted `push` producer, and exact job names. Review imports and SARIF are not supported in this acceptance-only version.

```sh
proofline checkpoint verify \
  --manifest .proofline/checkpoints.json \
  --milestone backfill \
  --repo OWNER/REPOSITORY \
  --commit FULL_SHA \
  --run RUN_ID \
  --attempt 1 \
  --prior expand=/absolute/path/to/expand/checkpoint.json \
  --out /absolute/path/to/new-checkpoint-directory
```

The checkout's `origin` must name the same `github.com` repository. A full SHA-1 or SHA-256 object name is required. Without `--base`, an individual commit uses its first parent. With `--base`, the CLI verifies that the exact base is a local ancestor of the selected head. The caller is responsible for preparing complete local history; the command never fetches or changes the checkout.

The repository-relative manifest path must identify an ordinary Git blob at `--commit`. The version is `proofline.checkpoint-manifest.v1`; [checkpoints.example.json](checkpoints.example.json) shows the complete tenant-migration example. Unknown fields, duplicate IDs or job selectors, dependency cycles, unsupported events or review sources, and manifests larger than 256 KiB are refused. Version 1 supports only `"accepted_source": "none"`. A required review remains visibly incomplete because this version imports no review evidence.

GitHub credentials are read from `GH_TOKEN`, then `GITHUB_TOKEN`. Public metadata can be read anonymously subject to GitHub's limits. The production client sends credentials only to `https://api.github.com`, refuses redirects, and reads at most ten 100-job pages. Each response is limited to 1 MiB, temporary GET failures receive at most two retries after the first request, and all collection must finish within 30 seconds.

The CLI validates the repository numeric ID and canonical name, head repository, fork status, run ID, attempt, workflow ID and path, `push` event, exact head SHA, and each job's available run identity before evaluation. A required job passes only when its status is `completed` and conclusion is `success`. `failure` and `timed_out` establish failure; missing, skipped, neutral, cancelled, pending, and unknown results are incomplete.

Every dependency listed by the milestone must be supplied explicitly with `--prior MILESTONE=PATH`. The prior record must have schema `proofline.checkpoint-evidence.v1`, source class `github_api`, the same task and repository, the named satisfied milestone, and a head that is a local ancestor of the current head. A dependency does not transfer its passing jobs to the current milestone.

`--out` must not already exist. The CLI stages and atomically publishes a directory containing:

- `checkpoint.json`, the versioned allowlisted evidence record;
- `summary.md`, a human-readable rendering;
- `SHA256SUMS`, covering the two generated files but not itself.

`--json` additionally writes exactly the saved `checkpoint.json` to standard output; diagnostics remain on standard error. Policy failures and unavailable evidence are still saved when local inputs and the output destination are valid. Existing output is never overwritten.

Exit codes are:

| Exit | Meaning |
|---:|---|
| 0 | The declared acceptance policy is satisfied. |
| 1 | Invocation, manifest, identity, dependency trust, protocol, or artifact writing was rejected. |
| 2 | Required evidence is missing, pending, incomplete, or an unsupported required review is absent. |
| 3 | A required acceptance job or already evaluated dependency establishes policy failure. |
| 4 | Required GitHub evidence could not be collected within the bounded retry/deadline policy. |

Render a saved record without GitHub or Proofline access:

```sh
proofline checkpoint report /absolute/path/to/checkpoint.json
```

Reporting replays the saved evaluation and exits zero when rendering succeeds, independently of the recorded policy verdict. It states when the evidence was observed and does not claim that the remote run still exists or is unchanged.
