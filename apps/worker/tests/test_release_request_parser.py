"""Unit tests for the chat-message parser of the release_check_assistant."""

from worker.workflows.release_check import parse_release_request


class TestParseReleaseRequest:
    def test_repo_and_tag(self) -> None:
        parsed = parse_release_request("check owner/repo v1.2.3")
        assert parsed is not None
        assert parsed.repository == "owner/repo"
        assert parsed.release_tag == "v1.2.3"

    def test_at_syntax(self) -> None:
        parsed = parse_release_request("https://github.com/owner/repo@v1.2.3 please")
        assert parsed is not None
        assert parsed.repository == "owner/repo"
        assert parsed.release_tag == "v1.2.3"

    def test_github_url_with_separate_tag(self) -> None:
        parsed = parse_release_request("https://github.com/owner/repo.git tag v2.0.0")
        assert parsed is not None
        assert parsed.repository == "owner/repo"
        assert parsed.release_tag == "v2.0.0"

    def test_no_repository(self) -> None:
        assert parse_release_request("v1.2.3") is None

    def test_no_tag(self) -> None:
        assert parse_release_request("check owner/repo please") is None

    def test_invalid_repository_shape(self) -> None:
        assert parse_release_request("owner/ v1.0") is None
