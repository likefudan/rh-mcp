"""Passkey-signed release requests (`scripts/release_approval.py`, `release-tag.yml`)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_approval  # noqa: E402
from release_approval import verify_release  # noqa: E402
from review_approval import apply_approval, apply_permission_approval  # noqa: E402
from tool_review import ReviewError  # noqa: E402

from tests.test_manifest_automation import candidate_from_active  # noqa: E402
from tests.test_review_approval import (  # noqa: E402
    MANIFEST,
    OpensslPasskey,
    _approval,
    _registry,
)

REPO = "likefudan/rh-mcp"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ("git", "-C", str(repo), *args), check=True, capture_output=True, text=True
    ).stdout.strip()


def _commit(repo: Path, version: str, *, changelog: str | None = None) -> str:
    (repo / "pyproject.toml").write_text(f'[project]\nname = "x"\nversion = "{version}"\n')
    (repo / "CHANGELOG.md").write_text(changelog or f"# Changelog\n\n## [{version}] — today\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", f"version {version}")
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.name", "t")
    _git(path, "config", "user.email", "t@example.invalid")
    _git(path, "config", "commit.gpgsign", "false")
    _git(path, "config", "tag.gpgsign", "false")
    _commit(path, "0.5.0")
    _git(path, "tag", "-a", "v0.5.0", "-m", "v0.5.0")
    return path


def _request(commit: str, **changes: Any) -> dict[str, Any]:
    signed: dict[str, Any] = {
        "kind": "release",
        "repo": REPO,
        "request_id": "0011223344556677",
        "version": "0.6.0",
        "commit": commit,
        "issued_at": "2026-12-15T11:55:00Z",
    }
    signed.update(changes)
    return signed


def _verify(
    repo: Path, tmp_path: Path, signed: dict[str, Any], **kwargs: Any
) -> tuple[str, str, str]:
    passkey = OpensslPasskey(tmp_path)
    return verify_release(
        _approval(signed, passkey.assert_(signed)),
        _registry(passkey),
        repo=REPO,
        repo_dir=repo,
        main_ref="main",
        now=kwargs.pop("now", NOW),
        **kwargs,
    )


def test_a_signed_request_for_the_head_of_main_is_accepted(repo: Path, tmp_path: Path) -> None:
    head = _commit(repo, "0.6.0")
    assert _verify(repo, tmp_path, _request(head)) == ("0.6.0", head, "Owner")


def test_a_commit_main_has_moved_past_is_still_on_main(repo: Path, tmp_path: Path) -> None:
    signed_commit = _commit(repo, "0.6.0")
    (repo / "later.txt").write_text("later\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "later")
    assert _verify(repo, tmp_path, _request(signed_commit))[1] == signed_commit


def test_a_commit_that_is_not_on_main_is_refused(repo: Path, tmp_path: Path) -> None:
    _git(repo, "switch", "-q", "-c", "feature")
    side = _commit(repo, "0.6.0")
    _git(repo, "switch", "-q", "main")
    with pytest.raises(ReviewError, match="not on main"):
        _verify(repo, tmp_path, _request(side))
    with pytest.raises(ReviewError, match="not in this repository"):
        _verify(repo, tmp_path, _request("f" * 40))


def test_the_commit_must_declare_and_describe_the_signed_version(
    repo: Path, tmp_path: Path
) -> None:
    head = _commit(repo, "0.6.0", changelog="# Changelog\n\n## [0.5.0] — earlier\n")
    with pytest.raises(ReviewError, match="no section"):
        _verify(repo, tmp_path, _request(head))
    with pytest.raises(ReviewError, match="does not declare"):
        _verify(repo, tmp_path, _request(head, version="0.7.0"))


def test_a_tag_is_never_replaced_and_versions_only_go_up(repo: Path, tmp_path: Path) -> None:
    released = _git(repo, "rev-parse", "HEAD")
    with pytest.raises(ReviewError, match="already exists"):
        _verify(repo, tmp_path, _request(released, version="0.5.0"))
    older = _commit(repo, "0.4.9")
    with pytest.raises(ReviewError, match="not newer"):
        _verify(repo, tmp_path, _request(older, version="0.4.9"))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"repo": "likefudan/ainvest"}, "different repository"),
        ({"kind": "permission_change"}, "not a release request"),
        ({"version": "v0.6.0"}, "malformed version"),
        ({"version": "0.6.0\n"}, "malformed version"),
        ({"request_id": "../../x"}, "malformed request_id"),
        ({"issued_at": "2026-12-15T10:30:00Z"}, "stale"),
        ({"issued_at": "2026-12-15T12:30:00Z"}, "stale"),
        ({"issued_at": "2026-12-15 11:55:00"}, "malformed issued_at"),
        ({"force": True}, "exactly"),
    ],
)
def test_malformed_stale_or_foreign_requests_are_refused(
    repo: Path, tmp_path: Path, changes: dict[str, Any], message: str
) -> None:
    head = _commit(repo, "0.6.0")
    with pytest.raises(ReviewError, match=message):
        _verify(repo, tmp_path, _request(head, **changes))
    with pytest.raises(ReviewError, match="malformed commit"):
        _verify(repo, tmp_path, _request("main"))


def test_the_signature_must_cover_the_request_and_come_from_a_registered_key(
    repo: Path, tmp_path: Path
) -> None:
    head = _commit(repo, "0.6.0")
    owner = OpensslPasskey(tmp_path)
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    stranger = OpensslPasskey(other_dir, name="Stranger")
    signed = _request(head)
    common = {"repo": REPO, "repo_dir": repo, "main_ref": "main", "now": NOW}
    with pytest.raises(ReviewError, match="does not cover"):
        verify_release(
            _approval(signed, owner.assert_(_request(head, version="0.6.1"))),
            _registry(owner),
            **common,
        )
    with pytest.raises(ReviewError):
        verify_release(_approval(signed, stranger.assert_(signed)), _registry(owner), **common)


def test_a_release_signature_is_not_a_review_or_a_permission_change(
    repo: Path, tmp_path: Path
) -> None:
    head = _commit(repo, "0.6.0")
    passkey = OpensslPasskey(tmp_path)
    signed = _request(head)
    approval = _approval(signed, passkey.assert_(signed))
    with pytest.raises(ReviewError, match="not a tool review"):
        apply_approval(candidate_from_active(), approval, MANIFEST, _registry(passkey))
    with pytest.raises(ReviewError, match="not a permission change"):
        apply_permission_approval(approval, MANIFEST, _registry(passkey))


def test_cli_refuses_quietly_and_reports_what_to_tag(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    head = _commit(repo, "0.6.0")
    passkey = OpensslPasskey(tmp_path)
    issued = (datetime.now(UTC) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    signed = _request(head, issued_at=issued)
    approval_path = tmp_path / "approval.json"
    approval_path.write_text(json.dumps(_approval(signed, passkey.assert_(signed))))
    registry = _registry(passkey)
    monkeypatch.setattr(release_approval, "load_registry", lambda _path: registry)
    output = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    argv = ["verify", "--approval", str(approval_path), "--repo", REPO, "--main", "main",
            "--repo-dir", str(repo)]
    assert release_approval.main(argv) == 0
    assert output.read_text() == f"version=0.6.0\ncommit={head}\n"
    assert release_approval.main([*argv[:4], "likefudan/ainvest", *argv[5:]]) == 1
    assert "refused: the release request is for a different repository" in capsys.readouterr().err


def test_the_workflow_verifies_before_it_can_tag() -> None:
    workflow = (ROOT / ".github/workflows/release-tag.yml").read_text()
    trigger, jobs = workflow.split("jobs:", 1)
    assert "workflow_dispatch:" in trigger
    assert "pull_request" not in trigger
    assert "push:" not in trigger
    assert "if: github.ref == 'refs/heads/main'" in jobs
    assert "environment: manifest-automation" in jobs
    assert "runs-on: ubuntu-latest" in jobs
    assert "contents: write" not in workflow
    verify = jobs.index("scripts/release_approval.py verify")
    key = jobs.index("secrets.RH_MCP_RELEASE_APP_PRIVATE_KEY")
    assert verify < key < jobs.index("git push origin")
    assert "/api/ci/releases/$REQUEST_ID/approval" in jobs
    assert "refusing to move or replace existing tag" in jobs
    # The signed commit is tagged, never checked out or run.
    assert "ref: main" in jobs
    assert 'git tag -a "$tag"' in jobs
    assert '"$COMMIT"' in jobs
