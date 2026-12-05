"""Release-check workflow: summarize every commit in a release and flag suspicious changes.

Give it a GitHub ``owner/repo`` and a release tag. The workflow resolves the
commit range back to the previous tag, classifies each commit (comments, minor
code change, major code change), flags suspicious signals (opaque encoded or
binary data, suspicious URLs, code unrelated to the repository's purpose,
massive amounts of change) and returns a Markdown report.
"""

from mistralai import workflows
from pydantic import BaseModel, Field

from worker.workflows import analysis, github_api


class ReleaseCheckInput(BaseModel):
    repository: str = Field(
        description='GitHub repository as "owner/repo", for example "python/cpython".'
    )
    release_tag: str = Field(
        description='The release tag to check, for example "v1.2.3".'
    )
    max_commits: int = Field(
        default=50,
        ge=1,
        le=200,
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


@workflows.workflow.define(name="release_suspicion_check")
class ReleaseSuspicionCheck:
    """Check the commits behind a release tag for suspicious activity."""

    @workflows.workflow.entrypoint
    async def run(self, data: ReleaseCheckInput) -> ReleaseCheckOutput:
        repository = (
            data.repository.strip()
            .removeprefix("https://github.com/")
            .removesuffix(".git")
        )
        if (
            repository.count("/") != 1
            or not repository.replace("/", "")
            .replace("-", "")
            .replace("_", "")
            .replace(".", "")
            .isalnum()
        ):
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

        previous_tag = await self._previous_tag(
            repository, data.release_tag, release_commit_date
        )

        if previous_tag is not None:
            comparison = await github_api.fetch_compare(
                repository, previous_tag, data.release_tag
            )
            commit_entries = list(comparison.get("commits", []))
            range_description = f"`{previous_tag}` → `{data.release_tag}`"
        else:
            commit_entries = await github_api.fetch_commits_at_ref(
                repository, data.release_tag, data.max_commits
            )
            commit_entries = list(commit_entries)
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
                analysis.format_commit_section(
                    sha, message, author, date, commit_analysis
                )
            )

        suspicious_commit_count = sum(1 for finding in findings if finding.suspicious)
        report = self._build_report(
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
        self, repository: str, release_tag: str, release_commit_date: str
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
        self,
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
