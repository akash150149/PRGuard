# PRGuard Architecture (Phase 1)

## Approved security boundary

```text
Pull request (including forks)
          |
          v
Workflow 1: scan (`pull_request`)
  - Runs scanners against untrusted PR code
  - Read-only repository permissions; no secrets
  - Uploads a bounded report artifact and PR metadata
          |
          v
Workflow 2: report (`workflow_run` after scan completion)
  - Runs in the trusted base-repository context
  - Downloads artifact as untrusted data
  - Validates schema and size; safely renders report
  - Writes the PR comment and status with narrowly scoped permissions
  - Does not check out or execute PR code
```

The scan and reporting responsibilities are split because scanners need to execute or inspect code supplied by a pull request, while commenting and setting status require write permissions. Keeping those capabilities in separate workflows reduces the impact of malicious pull-request code. The report workflow must still treat the artifact as hostile input: validate its schema and size, and escape content before rendering it. Fork pull requests follow the same safe path; the scan has no secrets and read-only permissions, and the trusted report workflow handles only validated data.

Do not use `pull_request_target` to check out or run pull-request code. That event may run with the base repository's elevated context; combining it with untrusted code execution can let an attacker misuse the workflow's token or secrets. Workflow implementation and hardening are scheduled for later phases.

## Packaging distinction

A **composite Action** packages a set of steps behind an Action interface that a workflow can call as one step. `action.yml` at the repository root is the Marketplace product descriptor. A **reusable workflow** packages complete jobs and workflow-level behavior, and is called from another workflow. Consumers choose a composite Action when they want to compose steps in their own jobs, and a reusable workflow when they want to delegate a complete job or pipeline. PRGuard plans to provide both; they are not interchangeable.

## Planned repository structure

- `src/prguard/` — Python package, shared constants and engine modules.
- `tests/` — focused unit, golden-file and security tests.
- `docs/` — user and contributor guides.
- `examples/` — sample policy and fuzz-target configuration.
- `.github/workflows/` — this repository's CI and PRGuard workflows.
- `action.yml` — root descriptor for the Marketplace composite Action (added in its packaging phase).

## Naming decision

The Python source of truth for the project name is `src/prguard/constants.py` (`PROJECT_NAME`). When the composite Action is introduced, its required `action.yml` name field will also contain the product name. GitHub's descriptor is declarative YAML and cannot import a Python constant, so these are the two intentional name declarations. The alternative—repeating the name in many code/config locations—would make renaming more error-prone.