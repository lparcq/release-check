"""Release-check workflows: summarize the commits behind a release tag and flag suspicious changes.

Three entry points share one analysis pipeline:

- `release_suspicion_check` — an API-style workflow with structured input/output,
  for scripts, schedules and the API.
- `release_check_assistant` — a conversational workflow publishable in Vibe: it
  asks for a repository and release tag in chat, runs the check and returns the
  Markdown report.
- `release_watch` — an API-style workflow that checks every repository on the
  watchlist for releases newer than the last recorded tag, audits the new range
  and records the checked tag on the workflow data branch.

All classify every commit (comments, minor code change, major code change) and
flag suspicious signals (opaque encoded or binary data, suspicious URLs, code
unrelated to the repository's purpose, massive amounts of change).
"""

import json
import re

import mistralai.workflows.plugins.mistralai as workflows_mistralai
import mistralai.workflows as workflows
from pydantic import BaseModel, Field

from worker.workflows import analysis, github_api

_REQUEST_TIMEOUT = 60 * 30
_MAX_INPUT_ATTEMPTS = 5

_CONFIG_REPOSITORY = "lparcq/release-check"
_CONFIG_BRANCH = "workflow/release_suspicion_check"
_WATCHLIST_PATH = "config/watched_repos.json"
_STATE_PATH = "config/checked_tags.json"


class ReleaseCheckInput(BaseModel):
    repository: str = Field(
        description='GitHub repository as "owner/repo", for example "python/cpython".'
    )
    release_tag: str = Field(
        description='The release tag to check, for example "v1.2.3".'
    )
    previous_tag: str | None = Field(
        default=None,
        description=(
            "Optional base tag of the checked range. By default the newest tag "
            "strictly before release_tag is used."
        ),
    )
    max_commits: int = Field(
        default=50,
        ge=1,
        le=500,
        description="Cap on how many commits of the range are analyzed in detail.",
    )


class CommitFinding(BaseModel):
    sha: str
    message: str
    author: str | None
    date: str | None
    change_types: list[str]
    suspicious: list[str]
    files_changed: int
    additions: int
    deletions: int


class ReleaseCheckOutput(BaseModel):
    repository: str
    release_tag: str
    previous_tag: str | None
    range_description: str
    commit_count: int
    suspicious_commit_count: int
    report_markdown: str
    commits: list[CommitFinding]


def _clean_repository(raw: str) -> str:
    repository = raw.strip()
    for prefix in ("https://github.com/", "http://github.com/", "git@github.com:"):
        repository = repository.removeprefix(prefix)
    return repository.removesuffix(".git")


def _valid_repository(repository: str) -> bool:
    if repository.count("/") != 1:
        return False
    owner, name = repository.split("/")
    return (
        bool(owner)
        and bool(name)
        and all(character.isalnum() or character in "-_." for character in owner + name)
    )


def parse_release_request(text: str) -> ReleaseCheckInput | None:
    """Parse a chat message like `owner/repo v1.2.3` or `https://github.com/owner/repo@v1.2.3`.

    Returns None when no repository, or no plausible tag, can be extracted.
    """
    repository_match = _REPOSITORY_PATTERN.search(text)
    if repository_match is None:
        return None
    repository = _clean_repository(repository_match.group())
    if not _valid_repository(repository):
        return None

    tag = _extract_tag(text[repository_match.end() :])
    if tag is None:
        return None
    return ReleaseCheckInput(repository=repository, release_tag=tag)


_REPOSITORY_PATTERN = re.compile(
    r"(?:https?://github\.com/|git@github\.com:)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
)
_EXPLICIT_TAG_PATTERN = re.compile(r"@([A-Za-z0-9][A-Za-z0-9._+-]*)")
_TAG_KEYWORD_PATTERN = re.compile(
    r"\btag\s+([A-Za-z0-9][A-Za-z0-9._+-]*)", re.IGNORECASE
)
_VERSION_LIKE_PATTERN = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._+-]*\d[A-Za-z0-9._+-]*)\b"
)


def _extract_tag(rest: str) -> str | None:
    """Extract a tag from the text after the repository.

    Accepted forms: an explicit `@v1.2.3`, a `tag v1.2.3` keyword, or any
    digit-containing token (version-like). Plain words like "please" are not tags.
    """
    for pattern in (_EXPLICIT_TAG_PATTERN, _TAG_KEYWORD_PATTERN, _VERSION_LIKE_PATTERN):
        match = pattern.search(rest)
        if match is not None:
            return match.group(1)
    return None


async def run_release_check(data: ReleaseCheckInput) -> ReleaseCheckOutput:
    """Resolve the release range, analyze every commit and build the report."""
    repository = _clean_repository(data.repository)
    if not _valid_repository(repository):
        raise workflows.WorkflowError(
            f"invalid repository {data.repository!r}: expected 'owner/repo'"
        )

    await github_api.fetch_repository(repository)
    languages = await github_api.fetch_languages(repository)
    language_profile = analysis.language_suffix_profile(languages)

    release_commit_date = await github_api.fetch_commit_date(
        repository, data.release_tag
    )
    if release_commit_date is None:
        raise workflows.WorkflowError(
            f"tag {data.release_tag!r} not found (or not resolvable) in {repository}"
        )

    previous_tag = data.previous_tag
    if previous_tag is None:
        previous_tag = await _previous_tag(
            repository, data.release_tag, release_commit_date
        )

    if previous_tag is not None:
        comparison = await github_api.fetch_compare(
            repository, previous_tag, data.release_tag
        )
        commit_entries = list(comparison.get("commits", []))
        range_description = f"`{previous_tag}` → `{data.release_tag}`"
    else:
        commit_entries = list(
            await github_api.fetch_commits_at_ref(
                repository, data.release_tag, data.max_commits
            )
        )
        range_description = (
            f"no previous tag found; the last {len(commit_entries)} commit(s) ending at "
            f"`{data.release_tag}`"
        )

    commit_entries = commit_entries[: data.max_commits]

    findings: list[CommitFinding] = []
    sections: list[str] = []
    for entry in commit_entries:
        sha = entry.get("sha", "")
        detail = await github_api.fetch_commit_detail(repository, sha)
        files = [
            analysis.CommitFile(
                filename=file.get("filename", ""),
                status=file.get("status", "modified"),
                additions=file.get("additions", 0),
                deletions=file.get("deletions", 0),
                patch=file.get("patch"),
            )
            for file in detail.get("files", [])
        ]
        commit_analysis = analysis.analyze_commit(files, language_profile)
        commit_info = detail.get("commit", {})
        message = commit_info.get("message", "")
        author = (commit_info.get("author") or {}).get("name")
        date = (commit_info.get("committer") or {}).get("date")
        findings.append(
            CommitFinding(
                sha=sha,
                message=message.splitlines()[0] if message else "",
                author=author,
                date=date,
                change_types=commit_analysis.change_types,
                suspicious=commit_analysis.suspicious,
                files_changed=commit_analysis.files_changed,
                additions=commit_analysis.additions,
                deletions=commit_analysis.deletions,
            )
        )
        sections.append(
            analysis.format_commit_section(sha, message, author, date, commit_analysis)
        )

    suspicious_commit_count = sum(1 for finding in findings if finding.suspicious)
    report = _build_report(
        repository=repository,
        release_tag=data.release_tag,
        range_description=range_description,
        findings=findings,
        suspicious_commit_count=suspicious_commit_count,
        sections=sections,
    )

    return ReleaseCheckOutput(
        repository=repository,
        release_tag=data.release_tag,
        previous_tag=previous_tag,
        range_description=range_description,
        commit_count=len(findings),
        suspicious_commit_count=suspicious_commit_count,
        report_markdown=report,
        commits=findings,
    )


async def _previous_tag(
    repository: str, release_tag: str, release_commit_date: str
) -> str | None:
    """Return the tag whose commit is the newest strictly before the release tag's commit.

    GitHub's tag listing order is not documented as date-ordered, so candidate tags
    (capped to keep the API cost bounded) are resolved to their commit dates first.
    """
    tags: list[dict] = []
    for page in range(1, 4):
        entries = await github_api.fetch_tags_page(repository, page)
        tags.extend(entries)
        if len(entries) < 100:
            break

    candidates = [tag for tag in tags if tag.get("name") != release_tag][:30]
    best_name: str | None = None
    best_date: str | None = None
    for tag in candidates:
        name = tag.get("name", "")
        date = await github_api.fetch_commit_date(repository, name)
        if date is None or date >= release_commit_date:
            continue
        if best_date is None or date > best_date:
            best_name, best_date = name, date
    return best_name


def _build_report(
    repository: str,
    release_tag: str,
    range_description: str,
    findings: list[CommitFinding],
    suspicious_commit_count: int,
    sections: list[str],
) -> str:
    lines = [
        f"# Release check: `{repository}` @ `{release_tag}`",
        "",
        f"- Commit range: {range_description}",
        f"- Commits analyzed: {len(findings)}",
        f"- Commits with suspicious findings: {suspicious_commit_count}",
    ]
    if suspicious_commit_count:
        lines += ["", "## Flagged commits", ""]
        for finding in findings:
            if not finding.suspicious:
                continue
            lines.append(
                f"- `{finding.sha[:10]}` — {finding.message}: {len(finding.suspicious)} finding(s)"
            )
            for flag in finding.suspicious:
                lines.append(f"  - ⚠️ {flag}")
    lines += ["", "## Commit details", ""]
    if sections:
        lines += [section + "\n\n---" for section in sections[:-1]]
        lines.append(sections[-1])
    else:
        lines.append("_No commits found in this range._")
    return "\n".join(lines)


class RepoWatchResult(BaseModel):
    repository: str
    latest_tag: str | None = None
    previously_checked_tag: str | None = None
    status: str
    suspicious_commit_count: int | None = None
    commits_remaining: int = 0
    report_markdown: str | None = None


class ReleaseWatchInput(BaseModel):
    repositories: list[str] | None = Field(
        default=None,
        description=(
            "Repositories to check as owner/repo. Defaults to the watchlist "
            "(config/watched_repos.json on the workflow data branch)."
        ),
    )
    max_commits: int = Field(
        default=50,
        ge=1,
        le=500,
        description=(
            "Cap on how many pending commits are reviewed per repository in one "
            "run. Commits beyond the cap stay queued in the state and are "
            "reviewed on the next run, so none are skipped."
        ),
    )
    update_state: bool = Field(
        default=True,
        description=(
            "Record the checked tags and pending commits on the workflow data "
            "branch after the run. Set to false for a dry run."
        ),
    )


class ReleaseWatchOutput(BaseModel):
    results: list[RepoWatchResult]
    reports_markdown: str


class RepoWatchState(BaseModel):
    """Per-repository watch state: current tag and the commits still to review."""

    tag: str
    previous_tag: str | None = None
    pending: list[str] = []


def _parse_watch_state(raw: object) -> RepoWatchState | None:
    """Parse one repository's state entry, migrating the plain-tag format."""
    if raw is None:
        return None
    if isinstance(raw, str):
        return RepoWatchState(tag=raw)
    if isinstance(raw, dict):
        return RepoWatchState(
            tag=raw.get("tag", ""),
            previous_tag=raw.get("previous_tag"),
            pending=list(raw.get("pending", [])),
        )
    return None


async def _analyze_commit_shas(
    repository: str,
    shas: list[str],
    language_profile: Any,
) -> tuple[list[CommitFinding], list[str]]:
    """Analyze a list of commit SHAs; returns findings and report sections."""
    findings: list[CommitFinding] = []
    sections: list[str] = []
    for sha in shas:
        detail = await github_api.fetch_commit_detail(repository, sha)
        files = [
            analysis.CommitFile(
                filename=file.get("filename", ""),
                status=file.get("status", "modified"),
                additions=file.get("additions", 0),
                deletions=file.get("deletions", 0),
                patch=file.get("patch"),
            )
            for file in detail.get("files", [])
        ]
        commit_analysis = analysis.analyze_commit(files, language_profile)
        commit_info = detail.get("commit", {})
        message = commit_info.get("message", "")
        author = (commit_info.get("author") or {}).get("name")
        date = (commit_info.get("committer") or {}).get("date")
        findings.append(
            CommitFinding(
                sha=sha,
                message=message.splitlines()[0] if message else "",
                author=author,
                date=date,
                change_types=commit_analysis.change_types,
                suspicious=commit_analysis.suspicious,
                files_changed=commit_analysis.files_changed,
                additions=commit_analysis.additions,
                deletions=commit_analysis.deletions,
            )
        )
        sections.append(
            analysis.format_commit_section(sha, message, author, date, commit_analysis)
        )
    return findings, sections


async def run_release_watch(data: ReleaseWatchInput) -> ReleaseWatchOutput:
    """Check every watched repository for releases newer than the recorded tag.

    Commits are never skipped: when a range holds more commits than max_commits,
    the unreviewed SHAs stay queued in the state (as a per-repository pending
    list) and are reviewed on the next run. A repository reports up-to-date
    only once its queue is empty and its tag matches the latest release.
    """
    repositories = data.repositories
    if repositories is None:
        watch_file = await github_api.fetch_file_content(
            _CONFIG_REPOSITORY, _WATCHLIST_PATH, _CONFIG_BRANCH
        )
        if watch_file is None:
            raise workflows.WorkflowError(
                f"watchlist {_WATCHLIST_PATH!r} not found on branch {_CONFIG_BRANCH!r}"
            )
        repositories = json.loads(watch_file["text"])

    state: dict[str, RepoWatchState] = {}
    state_sha: str | None = None
    state_file = await github_api.fetch_file_content(
        _CONFIG_REPOSITORY, _STATE_PATH, _CONFIG_BRANCH
    )
    if state_file is not None:
        raw_state = json.loads(state_file["text"])
        state_sha = state_file.get("sha")
        for repository, raw_entry in raw_state.items():
            parsed = _parse_watch_state(raw_entry)
            if parsed is not None:
                state[repository] = parsed

    results: list[RepoWatchResult] = []
    changed = False
    for raw in repositories:
        repository = _clean_repository(raw)
        release = await github_api.fetch_latest_release(repository)
        if release is None:
            results.append(
                RepoWatchResult(
                    repository=repository, status="error: no releases found"
                )
            )
            continue

        latest_tag = release.get("tag_name")
        if not isinstance(latest_tag, str) or not latest_tag:
            results.append(
                RepoWatchResult(
                    repository=repository, status="error: latest release has no tag"
                )
            )
            continue

        entry = state.get(repository)
        resume = entry is not None and entry.tag == latest_tag and bool(entry.pending)

        if entry is not None and entry.tag == latest_tag and not entry.pending:
            results.append(
                RepoWatchResult(
                    repository=repository,
                    latest_tag=latest_tag,
                    previously_checked_tag=entry.previous_tag,
                    status="up-to-date",
                )
            )
            continue

        if resume:
            base = entry.previous_tag
            range_description = (
                f"`{base}` → `{latest_tag}` (resumed: {min(len(entry.pending), data.max_commits)} "
                f"commit(s) reviewed this run, {max(0, len(entry.pending) - data.max_commits)} still queued)"
            )
        else:
            # A new release: build the review queue for the whole range.
            base = entry.tag if entry is not None else None
            if base is None:
                release_commit_date = await github_api.fetch_commit_date(
                    repository, latest_tag
                )
                if release_commit_date is None:
                    results.append(
                        RepoWatchResult(
                            repository=repository,
                            status="error: latest tag not resolvable",
                        )
                    )
                    continue
                base = await _previous_tag(
                    repository, latest_tag, release_commit_date
                )
            if base is not None:
                comparison = await github_api.fetch_compare(
                    repository, base, latest_tag
                )
                queue = [
                    commit.get("sha", "")
                    for commit in comparison.get("commits", [])
                    if commit.get("sha")
                ]
                range_description = f"`{base}` → `{latest_tag}`"
            else:
                entries = await github_api.fetch_commits_at_ref(
                    repository, latest_tag, 100
                )
                queue = [
                    commit.get("sha", "")
                    for commit in entries
                    if commit.get("sha")
                ]
                range_description = (
                    f"no previous tag found; the last {len(queue)} commit(s) ending at "
                    f"`{latest_tag}`"
                )
            entry = RepoWatchState(
                tag=latest_tag, previous_tag=base, pending=queue
            )
            if len(queue) > data.max_commits:
                range_description += (
                    f" — {len(queue) - data.max_commits} commit(s) queued for later runs"
                )

        await github_api.fetch_repository(repository)
        languages = await github_api.fetch_languages(repository)
        language_profile = analysis.language_suffix_profile(languages)

        chunk = entry.pending[: data.max_commits]
        entry.pending = entry.pending[data.max_commits :]
        findings, sections = await _analyze_commit_shas(
            repository, chunk, language_profile
        )
        suspicious_commit_count = sum(1 for finding in findings if finding.suspicious)
        report = _build_report(
            repository=repository,
            release_tag=latest_tag,
            range_description=range_description,
            findings=findings,
            suspicious_commit_count=suspicious_commit_count,
            sections=sections,
        )

        state[repository] = entry
        changed = True
        results.append(
            RepoWatchResult(
                repository=repository,
                latest_tag=latest_tag,
                previously_checked_tag=entry.previous_tag,
                status="checked" if not entry.pending else "partial",
                suspicious_commit_count=suspicious_commit_count,
                commits_remaining=len(entry.pending),
                report_markdown=report,
            )
        )

    if changed and data.update_state:
        await github_api.write_file_content(
            _CONFIG_REPOSITORY,
            _STATE_PATH,
            _CONFIG_BRANCH,
            json.dumps(
                {repo: entry.model_dump() for repo, entry in state.items()},
                indent=2,
                sort_keys=True,
            )
            + "\n",
            state_sha,
            "release watch: record checked tags and pending commits",
        )

    reports = "\n\n---\n\n".join(
        result.report_markdown for result in results if result.report_markdown
    )
    if not reports:
        reports = "No new releases to check."
    return ReleaseWatchOutput(results=results, reports_markdown=reports)


@workflows.workflow.define(
    name="release_suspicion_check",
    workflow_description=(
        "Audit the commits behind a GitHub release tag for suspicious activity: "
        "encoded or binary data, suspicious URLs, code unrelated to the "
        "repository, massive changes. Give it a repository and a release tag, "
        "with an optional previous_tag base of the range. (depends on the "
        "GITHUB_TOKEN secret for API rate limit and optional private access)"
    ),
)
class ReleaseSuspicionCheck:
    """Check the commits behind a release tag for suspicious activity."""

    @workflows.workflow.entrypoint
    async def run(self, data: ReleaseCheckInput) -> ReleaseCheckOutput:
        return await run_release_check(data)


@workflows.workflow.define(
    name="release_watch",
    workflow_description=(
        "Check every watched repository for releases newer than the recorded "
        "tag, audit the new commits and queue anything beyond the run cap for "
        "the next run. (depends on the GITHUB_TOKEN secret for API rate limit, "
        "the GITHUB_WRITE_TOKEN secret to persist state, and "
        "config/watched_repos.json plus config/checked_tags.json on the "
        "workflow/release_suspicion_check branch)"
    ),
)
class ReleaseWatch:
    """Check watched repositories for releases newer than the recorded tag."""

    @workflows.workflow.entrypoint
    async def run(self, data: ReleaseWatchInput) -> ReleaseWatchOutput:
        return await run_release_watch(data)


@workflows.workflow.define(
    name="release_check_assistant",
    workflow_display_name="Release Check",
    workflow_description=(
        "Audits the commits behind a GitHub release tag for suspicious activity: "
        "encoded or binary data, suspicious URLs, code unrelated to the repository, "
        "massive changes. Give it a repository and a release tag. "
        "(depends on the GITHUB_TOKEN secret for API rate limit and optional "
        "private access)"
    ),
)
class ReleaseCheckAssistant(workflows.InteractiveWorkflow):
    """Conversational release check, publishable in Vibe."""

    @workflows.workflow.entrypoint
    async def run(self) -> workflows_mistralai.ChatAssistantWorkflowOutput:
        await workflows_mistralai.send_assistant_message(
            "I audit the commits behind a GitHub release tag for suspicious activity "
            "(encoded or binary data, suspicious URLs, code unrelated to the "
            "repository, massive changes).\n\n"
            "Give me a repository and a release tag, for example: `owner/repo v1.2.3`."
        )

        for _ in range(_MAX_INPUT_ATTEMPTS):
            try:
                user_input = await self.wait_for_input(
                    workflows_mistralai.ChatInput(
                        prompt="e.g. owner/repo v1.2.3",
                    ),
                    timeout=_REQUEST_TIMEOUT,
                )
            except TimeoutError:
                return workflows_mistralai.ChatAssistantWorkflowOutput(
                    content=[
                        workflows_mistralai.TextOutput(
                            text="No answer received; closing the release check."
                        )
                    ]
                )

            text = " ".join(
                part.text for part in (user_input.message or []) if part.text
            )
            parsed = parse_release_request(text)
            if parsed is None:
                await workflows_mistralai.send_assistant_message(
                    "I couldn't read that. Use `owner/repo v1.2.3` (also accepted: "
                    "`https://github.com/owner/repo@v1.2.3`)."
                )
                continue

            try:
                result = await run_release_check(parsed)
            except workflows.WorkflowError as error:
                await workflows_mistralai.send_assistant_message(
                    f"That check failed: {error}. Give me another repository and tag."
                )
                continue

            return workflows_mistralai.ChatAssistantWorkflowOutput(
                content=[workflows_mistralai.TextOutput(text=result.report_markdown)],
                structuredContent={
                    "repository": result.repository,
                    "release_tag": result.release_tag,
                    "previous_tag": result.previous_tag,
                    "commit_count": result.commit_count,
                    "suspicious_commit_count": result.suspicious_commit_count,
                    "commits": [
                        finding.model_dump(exclude={"message"})
                        for finding in result.commits
                    ],
                },
            )

        return workflows_mistralai.ChatAssistantWorkflowOutput(
            content=[
                workflows_mistralai.TextOutput(
                    text="Too many unreadable answers; closing the release check. "
                    "Start me again with `owner/repo v1.2.3`."
                )
            ]
        )
