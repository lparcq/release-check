"""GitHub access settings for the release-check worker.

The optional token raises the GitHub API rate limit and unlocks private
repositories; without it only public repositories are reachable at the
unauthenticated limit. Set it as the Mistral workspace secret ``GITHUB_TOKEN``
(https://console.mistral.ai/secrets) or locally in the app-root ``.env``.
"""

from typing import Annotated

from env._base import BaseEnv
from env._mistral_secrets import WorkspaceSecret


class Env(BaseEnv):
    github_token: Annotated[str | None, WorkspaceSecret()] = None


env = Env()
