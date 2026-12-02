# Requiring a production review for a webshop checkout

## Who uses the check?

The webshop has a test shop called `staging` and a live shop called `production`. A release engineer configures CI once to require evidence that the review checked production. Developers see the result on each checkout pull request.

```mermaid
flowchart LR
    accTitle: Who uses the production review requirement?
    accDescr: The release engineer configures the requirement, CI checks the review for production coverage, and the checkout developer reads the result on the pull request.
    engineer["Release engineer"]
    ci["Webshop CI"]
    developer["Checkout developer"]
    subgraph workflow["Webshop pull-request workflow"]
        policy(["Require evidence that the review<br/>checked the live shop"])
        verify(["Check the review for<br/>production coverage"])
        result(["Read the result and<br/>any failure reason"])
    end
    engineer --- policy
    ci --- verify
    developer --- result
    classDef actor fill:#19384d,color:#ffffff,stroke:#7796ab
    classDef goal fill:#e7f2fa,color:#183247,stroke:#88aabf
    class engineer,ci,developer actor
    class policy,verify,result goal
```

The release engineer adds this step to a CI job that already uses the Proofline CLI:

```yaml
- name: Require production coverage for this pull request
  run: proofline ci review --require-environment production --fail-on serious
```

## What happens when a developer opens a checkout PR?

CI reads the completed review for this commit. With `--fail-on serious`, the CLI uses the server’s count of open serious findings.

```mermaid
sequenceDiagram
    accTitle: A checkout pull request with production required
    accDescr: CI reads the completed Proofline review. If the review skipped production, the job exits 2. If production was checked, the open serious findings determine the result.
    actor Dev as Checkout developer
    participant CI as Webshop CI
    participant CLI as Proofline CLI
    participant API as Proofline API
    Dev->>CI: Open a checkout PR
    CI->>CLI: Run the configured review step
    CLI->>API: Read the PR review for this commit
    API-->>CLI: Final review and recorded results
    alt Only the test shop was checked
        CLI-->>CI: Stop (exit 2), production check missing
    else Live shop checked, no open serious findings
        CLI-->>CI: Pass (exit 0)
    else Live shop checked, open serious findings
        CLI-->>CI: Stop (exit 3)
    else Live shop checked, finding counts unavailable
        CLI-->>CI: Stop (exit 4)
    end
    CI-->>Dev: Show the check result on the PR
```

With the default `proofline ci review` command, the same staging-only review can pass. Adding `--require-environment production` makes CI stop when the final review lacks evidence that production was checked.
