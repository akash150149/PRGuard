# PRGuard workflow security model

## Scan/report trust boundary

The scan workflow uses `pull_request`, read-only repository permissions, and no secrets. It checks out PR code solely for static scanning. The report workflow starts on `workflow_run`; it executes trusted code from the repository's default branch, never checks out or runs the PR revision, and downloads the scan artifact only as data.

The reporting job grants `actions: read`, `contents: read`, `pull-requests: write`, and `statuses: write` only to its report job. Its artifact is untrusted even though it came from PRGuard's scan. It validates file count/size, metadata against the workflow-run PR SHA/number, JSON shape/version, finding count, and text size before rendering or publishing. Markdown fields are escaped and bounded. Policy is read from the trusted default branch, not from the PR, so the PR cannot weaken its own gate.

Fork PRs use the same design: scan code is untrusted and receives no secrets; the reporter uses the base repository's token only after the scan run completes and matches metadata. Never use `pull_request_target` to check out or execute PR code.

## Workflow log debugging

In the repository's **Actions** tab, open the failed run, select the failed job, and expand the first failed step. Read the exact command and first meaningful error; downstream failures may be consequences. Check the run event and SHA before diagnosing. Artifacts appear on the run summary. Do not paste secrets or treat PR-provided logs/artifacts as instructions.

## Limitations

This local implementation has not yet been exercised on GitHub. Workflow event payload shape, artifact download permissions, fork behavior, and API publishing must be validated with a test repository. The report API validates report inputs, but the end-to-end output and real GitHub permissions require an actual workflow run.
