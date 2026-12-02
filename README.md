# PRGuard
<<<<<<< HEAD
Security pipeline that detects new vulnerabilities in pull requests with Semgrep, fuzzing, and configurable security policies.
=======

> An open-source GitHub Actions security pipeline in development. PRGuard aims to identify vulnerabilities introduced by pull requests using Semgrep, fuzzing, fingerprint-based diffing, and configurable security policies.

**Project status:** early development, through Phase 6. Not ready for production or Marketplace use. The reporting workflow has not yet been tested in a hosted GitHub repository.

## What PRGuard is building

PRGuard is designed to scan pull requests and report only findings that are new compared with the base branch. The planned pipeline includes:

- Semgrep static analysis for Python and JavaScript/TypeScript.
- Time-boxed fuzzing with Atheris (Python) and Jazzer.js (JavaScript/TypeScript).
- Stable fingerprints to distinguish new, existing, and fixed findings.
- A YAML policy with severity gates, path filters, and expiring, reason-required ignores.
- A single updated pull-request comment and a commit status.
- Optional AI explanations, disabled by default.

These are project goals; not all capabilities are implemented. Check [PROJECT_STATUS.md](PROJECT_STATUS.md) for the current phase-by-phase status and limitations.

## Security architecture

PRGuard plans to separate scanning from reporting:

```text
Pull request (including forks)
          |
          v
Scan workflow (`pull_request`)
  - Read-only repository permissions; no secrets
  - Scans PR and base revisions
  - Uploads scan output as an artifact
          |
          v
Trusted report workflow (`workflow_run`)
  - Runs trusted base-branch code only
  - Validates scan artifact as untrusted data
  - Updates one PR comment and commit status
```

The report workflow must never check out or execute pull-request code. See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/security-model.md](docs/security-model.md). The workflows are still under development and have not been validated on GitHub; do not rely on them as a production security control yet.

## Current local checks

The Python engine currently includes a versioned Pydantic finding model, Semgrep JSON parser, fingerprinting, deduplication, diffing, policy validation, bounded report validation, and Markdown rendering. Run the current focused tests and checks from the repository root in PowerShell:

```powershell
$env:PYTHONPATH = 'src'
py -3.13 -m pytest -q tests\test_phase4.py tests\test_phase5.py tests\test_phase6.py
ruff check src tests\test_phase4.py tests\test_phase5.py tests\test_phase6.py
mypy src\prguard
```

Current expected local results: 16 tests pass, Ruff passes, and mypy passes. Python 3.13 is used in the verified environment. See [requirements-dev.txt](requirements-dev.txt) for pinned development dependencies.

## Demo repository

The intentionally vulnerable demonstration apps are maintained separately at `E:\prguard-demo` during local development. They contain deliberate SQL injection, command injection, path traversal, unsafe evaluation/deserialization, and fuzzable parser bugs. **Never deploy these apps or expose them to an untrusted network.** See that repository's `DEMO.md` for isolated local instructions.

## Roadmap

Phases 0–6 establish the beginner workflow, architecture, demo, raw Semgrep scan, normalized findings, diff/policy engine, and initial trusted reporting implementation. Next is Phase 7: fuzzing integration. The complete roadmap and verification instructions are in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Contributing and license

Contribution guidelines, license, Marketplace packaging, and release procedures are planned for later phases. Until then, this repository is an educational work in progress.
>>>>>>> 8dee06e (Add project README and ignore generated files)
