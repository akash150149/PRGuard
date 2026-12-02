"""GitHub PR comment and commit-status helpers for the trusted report job."""
from typing import Any

COMMENT_MARKER = "<!-- prguard-report -->"


def find_comment_id(comments: list[dict[str, Any]]) -> int | None:
    """Return the existing bot comment ID, if the stable marker is present."""
    for comment in comments:
        body = comment.get("body")
        if isinstance(body, str) and COMMENT_MARKER in body:
            comment_id = comment.get("id")
            return comment_id if isinstance(comment_id, int) else None
    return None


def upsert_comment_script(markdown_path: str) -> str:
    """Generate a GitHub CLI script that reads Markdown from a file, not shell interpolation."""
    return f'''body=$(cat "{markdown_path}")
comment_id=$(gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" --paginate --jq '.[] | select(.body | contains("{COMMENT_MARKER}")) | .id' | head -n 1)
if [ -n "$comment_id" ]; then
  gh api "repos/$GITHUB_REPOSITORY/issues/comments/$comment_id" -X PATCH -f body="$body"
else
  gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" -f body="$body"
fi
'''


def status_payload(passed: bool, description: str) -> dict[str, str]:
    """Build a bounded commit-status payload from validated policy state."""
    return {
        "state": "success" if passed else "failure",
        "context": "PRGuard / policy",
        "description": description[:140],
    }
