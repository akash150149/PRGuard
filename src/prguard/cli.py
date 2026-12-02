"""Small CLI helpers for trusted report generation."""
import argparse
import json
from pathlib import Path

from .report import build_report, render_markdown, validate_report
from .schema import Finding


def _load_findings(path: Path) -> list[Finding]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    from .semgrep import parse_semgrep

    return parse_semgrep(payload)


def main() -> None:
    parser = argparse.ArgumentParser(prog="prguard")
    commands = parser.add_subparsers(dest="command", required=True)
    report_command = commands.add_parser("make-report")
    report_command.add_argument("--metadata", type=Path, required=True)
    report_command.add_argument("--pr-results", type=Path, required=True)
    report_command.add_argument("--base-results", type=Path, required=True)
    report_command.add_argument("--policy-result", type=Path, required=True)
    report_command.add_argument("--artifact-url")
    report_command.add_argument("--output", type=Path, required=True)
    workflow_command = commands.add_parser("workflow-report")
    workflow_command.add_argument("--raw-dir", type=Path, required=True)
    workflow_command.add_argument("--policy", type=Path, required=True)
    workflow_command.add_argument("--pull-request", type=int, required=True)
    workflow_command.add_argument("--head-sha", required=True)
    workflow_command.add_argument("--base-sha", required=True)
    workflow_command.add_argument("--artifact-url")
    workflow_command.add_argument("--output", type=Path, required=True)
    validate_command = commands.add_parser("render-report")
    validate_command.add_argument("--input", type=Path, required=True)
    validate_command.add_argument("--markdown-output", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "make-report":
        from .diff import compare_findings

        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
        policy_result = json.loads(args.policy_result.read_text(encoding="utf-8"))
        findings = compare_findings(_load_findings(args.base_results), _load_findings(args.pr_results))
        report = build_report(metadata, findings, policy_result, args.artifact_url)
        args.output.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    elif args.command == "workflow-report":
        from .diff import compare_findings
        from .policy import evaluate_findings, parse_policy

        raw_dir = args.raw_dir.resolve()
        if not raw_dir.is_dir():
            raise SystemExit("raw artifact directory is missing")
        base_findings = _load_findings(raw_dir / "semgrep-base.json")
        pr_findings = _load_findings(raw_dir / "semgrep-pr.json")
        findings = compare_findings(base_findings, pr_findings)
        policy = parse_policy(args.policy.read_text(encoding="utf-8"))
        policy_result = evaluate_findings(findings, policy)
        report = build_report({
            "pull_request_number": args.pull_request,
            "head_sha": args.head_sha,
            "base_sha": args.base_sha,
        }, findings, policy_result, args.artifact_url)
        args.output.write_text(report.model_dump_json(indent=2) + "\\n", encoding="utf-8")
    else:
        report = validate_report(args.input.read_bytes())
        args.markdown_output.write_text(render_markdown(report), encoding="utf-8")


if __name__ == "__main__":
    main()
