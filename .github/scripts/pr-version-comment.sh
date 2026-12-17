#!/usr/bin/env bash
# Replace prior version-preview bot comments and post the latest preview or error.
set -euo pipefail

MARKER="<!-- cdt-version-preview -->"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

render_comment_to_stdout() {
  python3 "${SCRIPT_DIR}/pr_version_comment.py"
}

if [[ "${VERSION_PREVIEW_DRY_RUN:-}" == "1" ]]; then
  render_comment_to_stdout
  exit 0
fi

PR_NUMBER="${PR_NUMBER:?PR_NUMBER is required}"
GITHUB_REPOSITORY="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"

delete_prior_comments() {
  gh api "repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments" --paginate \
    --jq ".[] | select(.body | contains(\"${MARKER}\")) | .id" |
    while read -r comment_id; do
      [[ -z "$comment_id" ]] && continue
      gh api --method DELETE "repos/${GITHUB_REPOSITORY}/issues/comments/${comment_id}"
    done
}

delete_prior_comments
BODY_FILE="$(mktemp)"
render_comment_to_stdout >"$BODY_FILE"
gh pr comment "$PR_NUMBER" --body-file "$BODY_FILE"
rm -f "$BODY_FILE"