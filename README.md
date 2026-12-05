# release-check

A Mistral Workflow that audits the commits behind a GitHub release tag for
suspicious activity.

## What it does

Given a GitHub repository (`owner/repo`) and a release tag, the
`release_suspicion_check` workflow:

1. Resolves the commit range: the release tag back to the previous tag (or the
   last `max_commits` commits ending at the tag when no previous tag exists).
2. Fetches every commit's diff from the GitHub REST API.
3. Classifies each commit into change types:
   - **comments** — comment/doc edits only (no functional lines touched)
   - **minor code change** — a few files, at most 30 changed lines
   - **major code change** — everything else
4. Flags suspicious signals per commit:
   - opaque encoded data (long base64-like blobs, long hex runs) or binary file
     content
   - suspicious URLs (raw-IP or punycode hosts, insecure `http://`, hosts
     outside an allowlist of ordinary dependency/source hosts)
   - code unrelated to the repository's purpose (file types the repo does not
     use, malware-typical filenames, pipe-to-shell / encoded-exec /
     credential-file patterns)
   - massive amount of change (20+ files or 500+ changed lines in one commit)
5. Returns a Markdown report with one section per commit, plus a summary of
   flagged commits.

## Running

Execute the `release_suspicion_check` workflow with:

```json
{
  "repository": "owner/repo",
  "release_tag": "v1.2.3",
  "max_commits": 50
}
```

`repository` and `release_tag` are required; `max_commits` (1–200) caps how
many commits are analyzed in detail.

## Configuration

- `GITHUB_TOKEN` — optional GitHub token (fine-grained PAT, read-only
  `Contents` access is enough). Set it as the Mistral workspace secret
  `GITHUB_TOKEN` (https://console.mistral.ai/secrets) or locally in `.env`.
  Without it, only public repositories are reachable and the unauthenticated
  API rate limit (60 requests/hour) applies; a release check performs roughly
  one request per commit plus a handful for tags, so the token is recommended.

## Development

```bash
bash tools/uv.sh lock
cd apps/worker
bash ../../tools/uv.sh run --all-packages pytest tests -q
```

Workflow code lives in `apps/worker/src/worker/workflows/`:
- `release_check.py` — the workflow definition
- `github_api.py` — GitHub REST activities (all network I/O)
- `analysis.py` — pure diff classification and suspicious-signal detection
