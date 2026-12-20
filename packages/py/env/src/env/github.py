"""GitHub access settings for the release-check worker.

The optional token raises the GitHub API rate limit and unlocks private
repositories; without it only public repositories are reachable at the
unauthenticated limit. Set it as the Mistral workspace secret GITHUB_TOKEN
(https://console.mistral.ai/secrets) or locally in the app-root .env.
The optional write token is a fine-grained PAT with Contents read/write on the
configuration repository only; it lets the watch workflow persist its state
on its own data branch. Set it as the workspace secret GITHUB_WRITE_TOKEN.
"""

from typing import Annotated

from env._base import BaseEnv
from env._mistral_secrets import WorkspaceSecret


class Env(BaseEnv):
    github_token: Annotated[str | None, WorkspaceSecret()] = None
    github_write_token: Annotated[str | None, WorkspaceSecret()] = None


env = Env()
