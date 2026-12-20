"""GitHub REST API activities for the release-check workflow.

All network I/O lives here; the workflow only awaits these activities. The
optional GITHUB_TOKEN (a Mistral workspace secret resolved through
env.github) raises the API rate limit and unlocks private repositories;
without it only public repositories are reachable at the unauthenticated limit.
The optional GITHUB_WRITE_TOKEN is a fine-grained token with Contents
read/write on the configuration repository only; it lets the watch workflow
persist its state on its own data branch.
"""

from datetime import timedelta
from typing import Any

from mistralai import workflows

with workflows.workflow.unsafe.imports_passed_through():
    from env.github import env as github_env

_GITHUB_API_BASE = "https://api.github.com"
_API_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}


async def _get_json(path: str, params: dict[str, str] | None = None) -> Any:
    import httpx

    headers = dict(_API_HEADERS)
    token = github_env.github_token
    if token:
        headers["Authorization"] = f"Bearer {token}"
    async with httpx.AsyncClient(base_url=_GITHUB_API_BASE, timeout=30.0) as client:
        response = await client.get(path, params=params, headers=headers)
        response.raise_for_status()
        return response.json()


async def _put_json(path: str, body: dict[str, Any]) -> Any:
    import httpx

    headers = dict(_API_HEADERS)
    token = github_env.github_write_token
    if not token:
        raise workflows.WorkflowError(
            "GITHUB_WRITE_TOKEN is not configured; cannot write workflow state"
        )
    headers["Authorization"] = f"Bearer {token}"
    async with httpx.AsyncClient(base_url=_GITHUB_API_BASE, timeout=30.0) as client:
        response = await client.put(path, json=body, headers=headers)
        response.raise_for_status()
        return response.json()


@workflows.activity(
    name="github_fetch_repository",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_repository(repository: str) -> dict[str, Any]:
    """Fetch repository metadata; doubles as an existence/permission check."""
    return await _get_json(f"/repos/{repository}")


@workflows.activity(
    name="github_fetch_languages",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_languages(repository: str) -> dict[str, int]:
    """Fetch the repository language breakdown, used as the code-profile baseline."""
    return await _get_json(f"/repos/{repository}/languages")


@workflows.activity(
    name="github_fetch_tags_page",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_tags_page(repository: str, page: int) -> list[dict[str, Any]]:
    """Fetch one page (up to 100 entries) of the repository tags."""
    return await _get_json(
        f"/repos/{repository}/tags", params={"per_page": "100", "page": str(page)}
    )


@workflows.activity(
    name="github_fetch_commit_date",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_commit_date(repository: str, ref: str) -> str | None:
    """Fetch the commit date of a tag or SHA (ISO 8601), or None when unavailable.

    A missing ref (404, or 422 No commit found for SHA) resolves to None instead of
    failing the activity, so the workflow can report an unknown tag cleanly.
    """
    import httpx

    try:
        commit = await _get_json(f"/repos/{repository}/commits/{ref}")
    except httpx.HTTPStatusError as error:
        if error.response.status_code in (404, 422):
            return None
        raise
    date = commit.get("commit", {}).get("committer", {}).get("date")
    return date if isinstance(date, str) else None


@workflows.activity(
    name="github_fetch_compare",
    start_to_close_timeout=timedelta(seconds=60),
)
async def fetch_compare(repository: str, base: str, head: str) -> dict[str, Any]:
    """Fetch the three-dot compare between two refs, as a trimmed commit list.

    The raw compare payload (full diffs and patches) can exceed the workflow
    event size limit on large ranges, so only the fields the workflow uses are
    returned: total_commits and each commit's sha and message.
    """
    comparison = await _get_json(f"/repos/{repository}/compare/{base}...{head}")
    commits = []
    for entry in comparison.get("commits", []):
        info = entry.get("commit", {})
        commits.append(
            {
                "sha": entry.get("sha", ""),
                "message": info.get("message", ""),
            }
        )
    return {
        "total_commits": comparison.get("total_commits"),
        "commits": commits,
    }


@workflows.activity(
    name="github_fetch_commits_at_ref",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_commits_at_ref(
    repository: str, ref: str, per_page: int
) -> list[dict[str, Any]]:
    """Fetch the commit history ending at a ref, newest first."""
    return await _get_json(
        f"/repos/{repository}/commits", params={"sha": ref, "per_page": str(per_page)}
    )


@workflows.activity(
    name="github_fetch_commit_detail",
    start_to_close_timeout=timedelta(seconds=60),
)
async def fetch_commit_detail(repository: str, sha: str) -> dict[str, Any]:
    """Fetch one commit with its changed files and patches."""
    return await _get_json(f"/repos/{repository}/commits/{sha}")


@workflows.activity(
    name="github_fetch_latest_release",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_latest_release(repository: str) -> dict[str, Any] | None:
    """Fetch the repository latest published release, or None when it has none."""
    import httpx

    try:
        return await _get_json(f"/repos/{repository}/releases/latest")
    except httpx.HTTPStatusError as error:
        if error.response.status_code == 404:
            return None
        raise


@workflows.activity(
    name="github_fetch_file_content",
    start_to_close_timeout=timedelta(seconds=30),
)
async def fetch_file_content(repository: str, path: str, ref: str) -> dict[str, Any] | None:
    """Fetch a text file content and blob SHA from a repository branch.

    Returns {"sha": str | None, "text": str}, or None when the file does not
    exist (404).
    """
    import base64
    import httpx

    try:
        data = await _get_json(
            f"/repos/{repository}/contents/{path}", params={"ref": ref}
        )
    except httpx.HTTPStatusError as error:
        if error.response.status_code == 404:
            return None
        raise
    raw = data.get("content") or ""
    if data.get("encoding") == "base64":
        text = base64.b64decode(raw).decode("utf-8")
    else:
        text = raw
    return {"sha": data.get("sha"), "text": text}


@workflows.activity(
    name="github_write_file_content",
    start_to_close_timeout=timedelta(seconds=60),
)
async def write_file_content(
    repository: str,
    path: str,
    branch: str,
    content: str,
    sha: str | None,
    message: str,
) -> dict[str, Any]:
    """Create or update a text file on a branch, using GITHUB_WRITE_TOKEN."""
    import base64

    body: dict[str, Any] = {
        "message": message,
        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
        "branch": branch,
    }
    if sha:
        body["sha"] = sha
    return await _put_json(f"/repos/{repository}/contents/{path}", body)
