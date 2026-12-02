# Policy reference (`.prguard.yml`)

PRGuard reads `.prguard.yml` from the repository root. Policy controls which findings are in scope, when findings warn or fail a run, and which findings have a temporary exception.

## Example

```yaml
fail_on: [high, critical]
warn_on: [medium]
scanners:
  sast: true
  fuzz: true
fuzz_duration: 90
fuzz_targets:
  - tests/fuzz_parser.py
include_paths: ["src/**"]
exclude_paths: ["**/generated/**"]
max_findings_in_comment: 20
ai:
  enabled: false
ignore:
  - rule_id: python.lang.security.audit.example
    path: "src/legacy/**"
    reason: "Temporary exception while this module is replaced."
    expires: 2027-06-30
```

## Settings

- `fail_on`: severities that fail the policy. Defaults to `high` and `critical`.
- `warn_on`: severities that warn without failing, unless they also meet the fail threshold. Defaults to `medium`.
- `scanners`: enable/disable the `sast` and `fuzz` scanners; both default to enabled.
- `fuzz_duration`: per-target fuzz budget in seconds, from 1 through 120; default 90.
- `fuzz_targets`: repository-relative targets to fuzz; defaults to no explicit targets.
- `include_paths`: optional glob allowlist. When nonempty, findings outside it are out of scope.
- `exclude_paths`: glob denylist, applied before the include list.
- `max_findings_in_comment`: maximum findings to display in a future comment renderer (1–100; default 20).
- `ai`: AI is off by default. Supported keys are `enabled`, `provider` (`gemini`, `claude`, `openai`, or `ollama`), `max_findings`, and `max_tokens`. The AI runtime is not implemented yet.
- `ignore`: temporary exceptions described below.

## Ignore rules

Each rule must have a nonblank `reason`, a valid ISO date in `expires`, and exactly one selector:

- `fingerprint`: suppress one exact finding fingerprint.
- `rule_id`: suppress all findings from a rule, optionally restricted with `path` glob.

A `path` may only be combined with `rule_id`. An ignore applies through its expiry date; starting the next day it no longer suppresses the finding and appears in `expired_ignores` in the policy result. Expiry is evaluated using the runner's current date unless a date is supplied to the API for testing.

## Policy outcomes

Only non-fixed findings that pass path filters are evaluated. Active ignores yield `ignored`. Otherwise, a finding at or above the highest configured fail threshold yields `fail`; a finding meeting only the warning threshold yields `warn`; the remainder yields `pass`. With an empty threshold list, that gate is disabled. The overall policy passes only if no finding fails.

Invalid YAML, unknown fields, unknown scanner/provider names, invalid ranges, missing ignore reasons/expiry, or malformed selectors are rejected with a message naming the invalid setting. This is intended to fail closed rather than silently weaken the policy.
