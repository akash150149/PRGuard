# PRGuard Learning Notes

## Glossary

- **CI (continuous integration):** Automatically runs checks when code changes, helping catch problems before they are merged.
- **CD (continuous delivery/deployment):** Automates preparing or releasing changes. Phase 0 does not deploy anything.
- **Workflow:** A YAML-defined automation recipe that GitHub Actions runs in response to events.
- **Event/trigger:** Something that starts a workflow, such as a push or pull request.
- **Runner:** The machine that executes a workflow job. `ubuntu-latest` requests a GitHub-hosted Ubuntu machine.
- **Job:** A set of steps run on a runner. Jobs are separate units GitHub can schedule.
- **Step:** One action or shell command inside a job.
- **Permission:** An allowed capability for the workflow token. `contents: read` permits reading repository files without granting repository write access.
- **GitHub Actions:** GitHub's automation service for running workflows and other tasks.
- **`GITHUB_SHA`:** A built-in environment variable containing the commit identifier associated with a workflow run.
- **Architecture:** A plan for how a system's parts interact, including where trust and responsibilities are separated.
- **Untrusted input:** Data or code that may be controlled by an outside contributor and must be validated before use.
- **Artifact:** A file or bundle uploaded by a workflow run so another job or workflow can download it later.
- **Composite Action:** A reusable GitHub Action that bundles multiple steps and is called as one workflow step.
- **Reusable workflow:** A complete GitHub Actions workflow that another workflow calls, typically to reuse jobs and pipeline logic.
- **Plugin interface:** A shared contract that different implementations follow, such as scanners that all provide a name, run operation, and result parser.
- **Source of truth:** The canonical location where a value is defined and maintained.
- **Static analysis:** Examining source code without running the program, often to identify suspicious or unsafe patterns.
- **Semgrep:** A static analysis tool that scans code using rules.
- **Base commit:** The commit a pull request is based on; it serves as the comparison version for later diff-only analysis.
- **Checkout:** Placing a selected repository revision's files in the workflow runner's workspace.
- **Workflow artifact:** Files uploaded from a workflow run so they can be downloaded or retained after the runner is gone.
- **Full-SHA pin:** A reference to an exact Git commit for a GitHub Action, rather than a movable version tag.
- **Fork pull request:** A pull request from a copy of a repository owned by another user or organization; its code is untrusted and must not receive secrets or write permissions.
- **Schema:** A documented structure and set of validation rules for data.
- **Finding:** A normalized record describing a potential security issue reported by a scanner.
- **Pydantic:** A Python library that validates data against typed models and produces clear validation errors.
- **Fingerprint:** A stable identifier derived from finding attributes; it supports matching the same issue across revisions.
- **Normalization:** Converting data from different tools into one predictable representation.
- **Deduplication:** Combining duplicate results so an issue is not reported repeatedly.
- **Golden-file test:** A test that compares program output with a saved expected example.
- **Diff engine:** Logic that compares two sets of findings and identifies new, existing, or fixed issues.
- **Set operation:** A way to compare collections; here, fingerprint set differences and intersections classify findings.
- **Policy:** Rules that determine whether findings pass, warn, or fail a scan.
- **YAML configuration:** Human-readable structured settings parsed and validated by the application.
- **Ignore rule:** A temporary, documented exception for a finding or scanner rule; PRGuard requires a reason and expiry date.
- **Glob:** A wildcard path pattern, such as `src/**`, used to match multiple file paths.
- **`workflow_run`:** A GitHub Actions trigger that starts a workflow after another workflow run completes.
- **Schema validation:** Checking that untrusted data has the expected fields, types, limits, and version before using it.
- **Commit status:** A success/failure signal attached to a commit that repository branch protection can require.
- **Least privilege:** Granting a job only the permissions necessary for its task.
- **HTML escaping:** Replacing special characters in untrusted text so they display as text rather than markup or executable content.

## Phase 0 notes

The `hello-world.yml` workflow demonstrates the basic structure: triggers (`push` and `pull_request`), a restricted top-level permission, a job, and two shell-command steps. It does not check out or modify source code, use secrets, or deploy anything.

## Phase 3 manual verification
This line is a harmless change for checking the Semgrep pull-request workflow.
