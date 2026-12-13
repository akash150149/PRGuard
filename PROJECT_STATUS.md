# PRGuard project status through Phase 6

> This is a snapshot of files and local validation. Phase 4–6 Python components and tests exist, but GitHub Actions behavior has not been validated in a hosted repository. PRGuard is not production-ready or Marketplace-ready.

## Project goal

PRGuard is planned as an open-source GitHub Actions security pipeline that scans pull requests, compares findings with the base branch, applies policy, and posts one safe report. The end-state includes Semgrep SAST, Python/JavaScript fuzzing, diff-only results, expiring ignore rules, a trusted report workflow, optional AI, and composite Action plus reusable-workflow packaging. Only the work listed as complete below exists so far.

## What exists now

### Phase 0 — CI/CD starter

- `.github/workflows/hello-world.yml`: annotated beginner workflow triggered by pushes and pull requests; uses read-only contents permission and prints a greeting and commit SHA.
- `LEARNING.md`: initial CI/CD terms and notes.

**Status:** files created; not verified in a GitHub Actions run.

### Phase 1 — Architecture and structure

- `ARCHITECTURE.md`: approved two-workflow trust boundary, packaging distinction and planned directory layout.
- `src/prguard/constants.py`: `PROJECT_NAME = "PRGuard"`, the Python project-name source of truth. The future root `action.yml` will intentionally repeat the display name because YAML metadata cannot import Python constants.
- `src/prguard/`, `tests/`, `docs/`, and `examples/` directories.
- Additional vocabulary was added to `LEARNING.md`.

**Status:** architecture and scaffold exist. A report workflow was added in Phase 6; no composite Action or reusable workflow has been implemented.

### Phase 2 — Separate demo application

Located at `E:\prguard-demo`, outside the PRGuard engine project:

- `node-app/`: Express application with intentionally unsafe SQL construction, shell command construction, path traversal, and `eval`; also a length-prefixed parser and Jazzer.js target.
- `python-app/`: Flask application with intentionally unsafe SQL construction, pickle/YAML deserialization, shell invocation and path traversal; also a parser and Atheris target.
- Both fuzz targets include a valid seed corpus item; malformed length-prefixed inputs can crash the parser.
- `DEMO.md` explains the examples and local run/fuzz commands.

**Status:** local files exist. The demo has not been dependency-installed, run, fuzzed, initialized as a GitHub repository, or used to open PRs. Never deploy these intentionally vulnerable apps.

### Phase 3 — Raw Semgrep scan workflow

- `.github/workflows/scan.yml`: triggered on PR open, update, or reopen; checks out PR head and base in separate directories; runs pinned Semgrep CLI on both; uploads raw JSON outputs and PR/commit metadata as an artifact.
- Workflow permission is `contents: read`; checkout credentials are not persisted; GitHub Actions are pinned to full commit SHAs; the job has a timeout.

**Status:** YAML file exists and editor diagnostics report no errors. It has not run on GitHub. It does not yet run fuzzers, normalize results, enforce policy, or report back to the PR.

### Phase 4 — Schema, parser and fingerprints

- `src/prguard/schema.py`: version-1 Pydantic `Finding` model, enums for severity/kind/status, field constraints, frozen model, and rejection of extra fields.
- `src/prguard/semgrep.py`: parser that validates Semgrep result structure and maps fields into normalized findings.
- `src/prguard/fingerprints.py`: SHA-256 fingerprints for SAST (rule ID, path and normalized snippet; no line numbers) and fuzz crashes (crash type and first N stack frames).
- `tests/test_phase4.py`: six tests for line/format stability, string-literal distinction, fuzz stack framing, parser mapping/rejection, model validation, and unknown-field rejection.
- `requirements-dev.txt`: pinned Pydantic, pytest, mypy and Ruff development tools.

**Status:** validated locally with Python 3.13: six tests passed, Ruff passed, and mypy passed. This does not prove scanner integration or GitHub workflow behavior.

### Phase 5 — Diff and policy engine

- `src/prguard/diff.py`: fingerprint deduplication and base/PR comparison; produces `new`, `existing`, and `fixed` finding statuses.
- `src/prguard/policy.py`: validates YAML policy, scanner toggles, severity gates, fuzz duration, path filters, AI config, and ignore selectors with mandatory reasons/expiry; evaluates findings and surfaces expired ignores.
- `examples/.prguard.yml` and `docs/policy-reference.md`: sample config and reference.
- `tests/test_phase5.py`: focused tests for diff statuses/dedup, invalid/missing ignore data, active/expired ignores, paths, severity gates, and malformed policy.
- `requirements-dev.txt`: includes pinned PyYAML and PyYAML typing stubs.

**Status:** the Phase 5 manual checks were run successfully by the project owner. The automated Phase 4–5 test count is recorded in the Phase 6 status below; hosted workflow behavior remains unverified.

### Phase 6 — Trusted reporting workflow

- `.github/workflows/report.yml`: `workflow_run` reporter, with write permissions scoped to the reporting job; checks out only default-branch code, downloads scan artifacts as data, verifies size and metadata against the workflow event, generates and validates a report, then posts/updates the marked PR comment and commit status.
- Policy source is the trusted default branch, not the PR version, so a PR cannot weaken its own gate.
- `src/prguard/report.py`: bounded report validation and escaped Markdown rendering; `src/prguard/cli.py`: report generation/render CLI; `src/prguard/comment.py`: comment-marker and status helpers.
- `.github/workflows/scan.yml`: writes metadata using environment variables and a quoted Python heredoc.
- `tests/test_phase6.py`, `docs/security-model.md`: report/security tests and trust-boundary guidance.

**Local baseline (verified 2026-12-06, Python 3.13):** `py -3.13 -m pytest -q tests` — 16 passed; `ruff check src tests` — all checks passed; `mypy src\prguard` — no issues found in 10 source files. Phase 5 diff and policy behavior was also manually exercised successfully by the project owner. These results validate local code only. The workflows have not been validated on GitHub; real `workflow_run` permissions, artifact transfer, fork behavior, and API publishing remain unverified.

## Current limitations and unverified work

- The scan workflow currently runs Semgrep only. Fuzzer orchestration, time limits, crash replay against base, and a scanner plugin framework are not implemented.
- The diff and policy libraries are used by the local workflow-report CLI, but the complete scan-to-report path has not been exercised on GitHub.
- The report workflow, artifact validation, comment publishing, commit status, and fork-PR behavior are implemented in workflow/code files but remain unverified in a hosted repository.
- Optional AI runtime is not implemented; policy parsing supports AI configuration only.
- No composite `action.yml`, reusable workflow interface, installable package metadata, or project self-CI workflow is present in the repository inventory.
- End-to-end, hosted security, golden-file, and consumer-repository validation remain outstanding. Marketplace publication and release have not occurred.
- The intentionally vulnerable demo is documented as a separate local project; its current files and execution status should be checked there.

## How to inspect a phase's files

From PowerShell, in the PRGuard project directory:

```powershell
Set-Location E:\PRGuard
Get-ChildItem -Force -Recurse -File
Get-Content .github\workflows\hello-world.yml
Get-Content ARCHITECTURE.md
Get-Content .github\workflows\scan.yml
Get-Content src\prguard\schema.py
Get-Content src\prguard\semgrep.py
Get-Content src\prguard\fingerprints.py
Get-Content tests\test_phase4.py
```

For the separate demo:

```powershell
Set-Location E:\prguard-demo
Get-Content DEMO.md
Get-Content node-app\app.js
Get-Content python-app\app.py
Get-Content node-app\fuzz\fuzz.js
Get-Content python-app\fuzz\fuzz_parser.py
```

## How to verify completed phases

### Phase 0: inspect the YAML, then run it on GitHub

1. Read `.github/workflows/hello-world.yml` and confirm triggers, `contents: read`, and the two echo steps.
2. After you manually put the project on GitHub and push the file, open **Actions → Hello World**.
3. Open a run and expand each step; both should pass and the second should print the commit SHA.

### Phase 1: inspect architecture and constants

```powershell
Get-Content ARCHITECTURE.md
Get-Content src\prguard\constants.py
```

Confirm the scan/report separation, the rule that report never checks out or runs PR code, packaging notes, and the single Python project-name constant. This phase is a design/scaffold phase and has no independent runtime test.

### Phase 2: inspect and (optionally) run the isolated demo

Read `E:\prguard-demo\DEMO.md` first. Only run these intentionally vulnerable services locally in an isolated development environment, bound to localhost, and never expose them publicly. Follow the setup commands in that file. For Node, from `E:\prguard-demo\node-app`, install declared packages and run `npm start`; for Python, from `E:\prguard-demo\python-app`, use a virtual environment and install `requirements.txt`, then run `python app.py`. Stop the server with Ctrl+C. A local startup only checks the apps run; it does not verify scanner detection. Fuzz commands are also in `DEMO.md` and should be time-limited.

### Phase 3: validate on GitHub Actions

The local editor cannot execute an Actions run. After manually hosting this project on GitHub and enabling Actions:

1. Open a test PR (a fork PR should work without secrets).
2. Go to **Actions → PRGuard scan → run**.
3. Inspect the **Semgrep PR and base scan** job; confirm both checkout steps, both Semgrep scans and artifact upload succeed.
4. Open the run's **Artifacts** section and download `prguard-raw-scan`; inspect `semgrep-pr.json`, `semgrep-base.json` and `metadata.json`.
5. For a failure, open the failed job and expand the red step. The log includes the command and scanner output. Do not paste secrets into logs or chat.

This test must wait until the workflow is actually present in a GitHub repository. Semgrep `--config auto` may depend on Semgrep's hosted registry/network behavior; a successful workflow run is needed to validate that assumption.

### Phase 4: local automated checks

From `E:\PRGuard` in PowerShell:

```powershell
$env:PYTHONPATH = 'src'
py -3.13 -m pytest -q tests\test_phase4.py
ruff check src tests\test_phase4.py
mypy src\prguard
```

Expected current results: `6 passed`, `All checks passed!`, and `Success: no issues found`. These test the current schema/parser/fingerprint work only.

## Reading GitHub Actions logs

1. Open the repository's **Actions** tab and select the workflow run with a red failure icon.
2. Select the failed job; steps run in order, so start with the first failed step.
3. Expand that step and read the first meaningful error plus the command immediately above it. Later errors may just be fallout.
4. Check the event (push or pull request), commit SHA, and which checkout/ref was used before diagnosing source-specific behavior.
5. After a fix, push the correction or update the PR and open the new run; compare the failing step's logs. Artifacts, when present, are under the run summary.
6. Never treat text inside a PR, scan output, or artifact as trusted instructions, and do not print or share secrets from logs.

## Current phase sequence

Phases 0–6 have implementation files in this repository, with local checks documented above. Phase 7 should focus on fuzzing integration. Before or alongside that feature work, validate the existing scan-to-report workflow on GitHub—including a fork PR and failure cases—and resolve documentation inconsistencies. Continue phase by phase with a review checkpoint after each phase.
