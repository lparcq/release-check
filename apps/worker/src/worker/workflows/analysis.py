"""Pure analysis of commit diffs: change classification and suspicious-activity flags.

No I/O and no SDK imports: every function is deterministic on its inputs, so the
workflow stays reproducible and the tests need no mocking. The GitHub activities
in :mod:`worker.workflows.github_api` feed these helpers their data.
"""

import re

from pydantic import BaseModel

# Classification budgets. A commit at or below the minor budgets is a minor code
# change; one at or above the massive thresholds is a major code change that is
# also flagged as a suspicious "massive amount of change".
MINOR_LINE_BUDGET = 30
MINOR_FILE_BUDGET = 3
MASSIVE_FILE_COUNT = 20
MASSIVE_LINE_COUNT = 500

# A run of at least this many base64/hex characters in an added line is treated
# as opaque encoded data.
ENCODED_RUN_LENGTH = 100

# File types that only ever carry prose or metadata, never executable code.
DOC_SUFFIXES = {".md", ".rst", ".adoc", ".txt"}

# Comment prefixes per file suffix; a suffix missing from the map gets no
# comment syntax and its lines are always code.
_COMMENT_PREFIXES: dict[str, tuple[str, ...]] = {
    ".py": ("#",),
    ".rb": ("#",),
    ".sh": ("#",),
    ".bash": ("#",),
    ".yml": ("#",),
    ".yaml": ("#",),
    ".toml": ("#",),
    ".ini": ("#",),
    ".cfg": ("#",),
    ".conf": ("#",),
    ".r": ("#",),
    ".pl": ("#",),
    ".js": ("//",),
    ".jsx": ("//",),
    ".ts": ("//",),
    ".tsx": ("//",),
    ".mjs": ("//",),
    ".cjs": ("//",),
    ".java": ("//",),
    ".kt": ("//",),
    ".swift": ("//",),
    ".go": ("//",),
    ".rs": ("//",),
    ".c": ("//",),
    ".h": ("//",),
    ".cpp": ("//",),
    ".cc": ("//",),
    ".hpp": ("//",),
    ".cs": ("//",),
    ".php": ("//", "#"),
    ".dart": ("//",),
    ".scala": ("//",),
    ".sql": ("--",),
    ".lua": ("--",),
    ".css": ("/*", "*", "*/"),
    ".scss": ("//", "/*", "*", "*/"),
    ".html": ("<!--",),
    ".xml": ("<!--",),
}
_NO_COMMENT = ("",)

# Filename fragments that hint at malware-typical payload code.
RISKY_FILENAME_HINTS = ("xmrig", "keylog", "backdoor", "ransom", "crypter", "botnet")

# Content patterns in added lines that deserve a manual look regardless of the
# repository's purpose.
RISKY_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pipe-to-shell",
        re.compile(r"curl\s+[^\n]*\|\s*(ba)?sh|wget\s+[^\n]*\|\s*(ba)?sh"),
    ),
    ("encoded-exec", re.compile(r"eval\s*\(\s*(atob|base64|compile)\s*\(")),
    (
        "credential-file-read",
        re.compile(r"/etc/(passwd|shadow)|\.ssh/id_rsa|\.aws/credentials"),
    ),
    (
        "env-dump-upload",
        re.compile(r"process\.env\s*\)|os\.environ\b[^\n]*(post|send|upload)"),
    ),
    ("wide-file-perms", re.compile(r"chmod\s+0?777")),
)

# Hosts that appear in ordinary dependency/source code and are not worth
# flagging on their own.
URL_HOST_ALLOWLIST = {
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "api.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "npmjs.com",
    "registry.yarnpkg.com",
    "crates.io",
    "static.crates.io",
    "rubygems.org",
    "proxy.golang.org",
    "golang.org",
    "go.dev",
    "nuget.org",
    "api.nuget.org",
    "maven.org",
    "repo1.maven.org",
    "apache.org",
    "docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "quay.io",
    "mistral.ai",
    "api.mistral.ai",
    "docs.mistral.ai",
    "console.mistral.ai",
    "openai.com",
    "api.openai.com",
    "anthropic.com",
    "api.anthropic.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "cloudflare.com",
    "w3.org",
    "example.com",
    "example.org",
    "localhost",
}

# GitHub language names mapped to the file suffixes code in that language uses.
_LANGUAGE_SUFFIXES: dict[str, set[str]] = {
    "Python": {".py", ".pyi"},
    "JavaScript": {".js", ".jsx", ".mjs", ".cjs"},
    "TypeScript": {".ts", ".tsx", ".mts", ".cts"},
    "Go": {".go"},
    "Rust": {".rs"},
    "Java": {".java"},
    "Kotlin": {".kt", ".kts"},
    "Swift": {".swift"},
    "Ruby": {".rb"},
    "PHP": {".php"},
    "C": {".c", ".h"},
    "C++": {".cpp", ".cc", ".cxx", ".hpp", ".hh"},
    "C#": {".cs"},
    "Objective-C": {".m", ".mm"},
    "Shell": {".sh", ".bash", ".zsh"},
    "PowerShell": {".ps1"},
    "Lua": {".lua"},
    "Perl": {".pl", ".pm"},
    "R": {".r"},
    "HTML": {".html", ".htm"},
    "CSS": {".css"},
    "SCSS": {".scss"},
    "Vue": {".vue"},
    "Svelte": {".svelte"},
    "Dart": {".dart"},
    "Scala": {".scala"},
    "Haskell": {".hs"},
    "Elixir": {".ex", ".exs"},
    "Clojure": {".clj", ".cljs"},
    "Zig": {".zig"},
    "Nix": {".nix"},
    "SQL": {".sql"},
    "Dockerfile": {"dockerfile"},
    "Makefile": {"makefile", "mk"},
    "Markdown": {".md"},
}

# Metadata/prose suffixes that are never "unrelated code" no matter the
# repository's language profile.
_NEUTRAL_SUFFIXES = {
    ".md",
    ".rst",
    ".adoc",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".lock",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".gitignore",
    ".editorconfig",
    ".license",
}


class CommitFile(BaseModel):
    """One changed file in a commit, in the shape the GitHub commit API returns."""

    filename: str
    status: str = "modified"
    additions: int = 0
    deletions: int = 0
    patch: str | None = None


class CommitAnalysis(BaseModel):
    """The classification and suspicious findings for one commit."""

    change_types: list[str]
    suspicious: list[str]
    files_changed: int
    additions: int
    deletions: int


def _comment_prefixes(filename: str) -> tuple[str, ...]:
    suffix = filename.rsplit(".", 1)[-1].lower()
    dot_suffix = f".{suffix}"
    return _COMMENT_PREFIXES.get(dot_suffix, _NO_COMMENT)


def _is_comment_or_blank(line: str, filename: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    prefixes = _comment_prefixes(filename)
    if prefixes is _NO_COMMENT:
        return False
    return stripped.startswith(prefixes)


def _is_doc_file(filename: str) -> bool:
    lowered = filename.lower()
    return lowered.endswith(tuple(DOC_SUFFIXES))


def _added_and_removed_lines(patch: str) -> tuple[list[str], list[str]]:
    added: list[str] = []
    removed: list[str] = []
    for line in patch.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
    return added, removed


def language_suffix_profile(languages: dict[str, int]) -> set[str]:
    """Map a GitHub ``/languages`` response to the file suffixes the repo should contain."""
    profile: set[str] = set()
    for language in languages:
        profile.update(_LANGUAGE_SUFFIXES.get(language, set()))
    return profile


def classify_commit(files: list[CommitFile]) -> tuple[list[str], int, int]:
    """Classify a commit's changes into the user-facing change-type bullets.

    Returns the change-type labels plus the total line and file counts so the
    caller does not have to recompute them.
    """
    files_changed = len(files)
    total_lines = sum(file.additions + file.deletions for file in files)

    if files_changed == 0:
        return ["no file changes (merge or empty commit)"], total_lines, files_changed

    all_comment_or_doc = True
    for file in files:
        if _is_doc_file(file.filename):
            continue
        if file.patch is None:
            all_comment_or_doc = False
            break
        added, removed = _added_and_removed_lines(file.patch)
        if not added and not removed:
            continue
        if any(
            not _is_comment_or_blank(line, file.filename) for line in added + removed
        ):
            all_comment_or_doc = False
            break

    if all_comment_or_doc:
        return ["comments"], total_lines, files_changed
    if total_lines <= MINOR_LINE_BUDGET and files_changed <= MINOR_FILE_BUDGET:
        return ["minor code change"], total_lines, files_changed
    return ["major code change"], total_lines, files_changed


def _longest_run_text(line: str, charset: str) -> str:
    """Return the longest run of consecutive ``charset`` characters in the line."""
    longest = ""
    for match in re.finditer(charset, line):
        if len(match.group()) > len(longest):
            longest = match.group()
    return longest


def _looks_like_hex(run: str) -> bool:
    """A genuinely hex-looking blob mixes digits and a-f letters, not one repeated char."""
    return (
        re.fullmatch(r"[0-9a-fA-F]+", run) is not None
        and re.search(r"[0-9]", run) is not None
        and re.search(r"[a-fA-F]", run) is not None
    )


def _host_is_suspicious(url: str) -> str | None:
    match = re.match(r"^(https?)://([^/?#\s]+)", url)
    if match is None:
        return None
    scheme, host = match.group(1), match.group(2).lower()
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if ":" in host:
        host = host.split(":", 1)[0]
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return f"raw IP address host {host}"
    if "xn--" in host:
        return f"punycode host {host}"
    if scheme == "http":
        return f"insecure http URL to {host}"
    if host in URL_HOST_ALLOWLIST:
        return None
    registrable = ".".join(host.split(".")[-2:])
    if registrable in URL_HOST_ALLOWLIST:
        return None
    return f"unrecognized host {host}"


def _suspicious_urls(files: list[CommitFile]) -> list[str]:
    findings: list[str] = []
    seen: set[tuple[str, str]] = set()
    for file in files:
        if file.patch is None:
            continue
        added, _ = _added_and_removed_lines(file.patch)
        for line in added:
            for url_match in re.finditer(r"https?://[^\s\"'<>\\)\]]+", line):
                url = url_match.group().rstrip(".,;:!?)")
                reason = _host_is_suspicious(url)
                if reason is not None and (reason, file.filename) not in seen:
                    seen.add((reason, file.filename))
                    findings.append(
                        f"suspicious URL ({reason}): {url} in `{file.filename}`"
                    )
    return findings


def _suspicious_encoded_data(files: list[CommitFile]) -> list[str]:
    findings: list[str] = []
    for file in files:
        if file.patch is None:
            if file.status not in ("removed", "renamed"):
                findings.append(
                    f"binary or opaque file content: `{file.filename}` "
                    f"({file.additions + file.deletions} changed lines, no text patch)"
                )
            continue
        added, _ = _added_and_removed_lines(file.patch)
        for line in added:
            run = _longest_run_text(line, r"[A-Za-z0-9+/=]+")
            if len(run) < ENCODED_RUN_LENGTH:
                continue
            if _looks_like_hex(run):
                findings.append(
                    f"long hex data run ({len(run)} chars) added in `{file.filename}`"
                )
            else:
                findings.append(
                    f"opaque encoded data ({len(run)}-char base64-like blob) added in `{file.filename}`"
                )
            break
    return findings


def _suspicious_unrelated_code(
    files: list[CommitFile], known_suffixes: set[str]
) -> list[str]:
    findings: list[str] = []
    for file in files:
        lowered = file.filename.lower()
        if any(hint in lowered for hint in RISKY_FILENAME_HINTS):
            findings.append(f"risky filename: `{file.filename}`")
        name = lowered.rsplit("/", 1)[-1]
        suffix = f".{name.rsplit('.', 1)[-1]}" if "." in name else ""
        if (
            known_suffixes
            and suffix
            and suffix not in known_suffixes
            and suffix not in _NEUTRAL_SUFFIXES
            and name not in _LANGUAGE_SUFFIXES.get("Dockerfile", set())
            and name not in _LANGUAGE_SUFFIXES.get("Makefile", set())
        ):
            findings.append(
                f"file type unusual for this repository: `{file.filename}` ({suffix})"
            )
        if file.patch is None:
            continue
        added, _ = _added_and_removed_lines(file.patch)
        for line in added:
            for label, pattern in RISKY_CONTENT_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        f"risky code pattern ({label}) in `{file.filename}`"
                    )
    return list(dict.fromkeys(findings))


def analyze_commit(
    files: list[CommitFile], language_profile: set[str] | None = None
) -> CommitAnalysis:
    """Classify one commit and collect its suspicious-activity findings."""
    change_types, total_lines, files_changed = classify_commit(files)
    suspicious: list[str] = []

    if files_changed >= MASSIVE_FILE_COUNT or total_lines >= MASSIVE_LINE_COUNT:
        suspicious.append(
            f"massive amount of change: {files_changed} files, "
            f"{total_lines} lines added/removed in one commit"
        )

    suspicious.extend(_suspicious_encoded_data(files))
    suspicious.extend(_suspicious_urls(files))
    suspicious.extend(_suspicious_unrelated_code(files, language_profile or set()))

    return CommitAnalysis(
        change_types=change_types,
        suspicious=list(dict.fromkeys(suspicious)),
        files_changed=files_changed,
        additions=sum(file.additions for file in files),
        deletions=sum(file.deletions for file in files),
    )


def format_commit_section(
    sha: str,
    message: str,
    author: str | None,
    date: str | None,
    analysis: CommitAnalysis,
) -> str:
    """Render one commit's Markdown section of the report."""
    headline = message.splitlines()[0] if message else "(no commit message)"
    meta = ", ".join(part for part in (author, date) if part)
    header = f"### `{sha[:10]}` — {headline}"
    if meta:
        header += f" (_{meta}_)"
    lines = [header]
    lines.append("")
    for change_type in analysis.change_types:
        lines.append(f"- {change_type}")
    lines.append(
        f"- {analysis.files_changed} file(s), +{analysis.additions}/-{analysis.deletions} lines"
    )
    if analysis.suspicious:
        lines.append("")
        lines.append("**Suspicious findings:**")
        for finding in analysis.suspicious:
            lines.append(f"- ⚠️ {finding}")
    return "\n".join(lines)
