"""Automation stays narrower than the credential and manifest boundaries."""

from __future__ import annotations

import copy
import json
import urllib.error
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import manifest_automation as automation  # noqa: E402
from manifest_automation import (  # noqa: E402
    AutomationError,
    _run_discovery,
    classify_candidate,
    prepare_refresh,
    require_stable_candidates,
    seal_candidate,
    stable_candidate_bytes,
)
from release_notes import render  # noqa: E402

from rh_mcp.manifest import load_active_manifest, load_manifest_file  # noqa: E402
from rh_mcp.validation import json_safe  # noqa: E402


def candidate_from_active() -> dict[str, Any]:
    manifest = load_active_manifest()
    return {
        "candidate": True,
        "observed_at": "2026-08-13T08:00:00+00:00",
        "tools": [
            {
                "provider_tool_name": entry.provider_tool_name,
                "description": entry.description,
                "input_schema": json_safe(entry.input_schema),
                "output_schema": json_safe(entry.output_schema),
                "annotations": json_safe(entry.annotations),
                "capability": None,
                "disposition": "denied",
                "mutates": None,
                "rationale": "UNREVIEWED",
            }
            for entry in manifest.entries
        ],
    }


def write_json(path: Path, value: Any) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _completed(returncode: int, *, stdout: bytes = b"", stderr: bytes = b"") -> Any:
    return subprocess.CompletedProcess(
        args=("rh-mcp", "admin", "discover"),
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_provider_failure_retries_privately_then_clears_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    diagnostic = tmp_path / "private/state/last-error.log"
    destination = tmp_path / "candidate.json"
    candidate = json.dumps(candidate_from_active()).encode()
    responses = iter(
        (
            _completed(1, stdout=b"unsanitized-candidate", stderr=b"safe provider detail"),
            _completed(0, stdout=candidate),
        )
    )
    calls: list[tuple[Any, ...]] = []
    sleeps: list[float] = []

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["capture_output"] is True
        return next(responses)

    def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        assert diagnostic.stat().st_mode & 0o777 == 0o600
        text = diagnostic.read_text()
        assert "safe provider detail" in text
        assert "unsanitized-candidate" not in text

    monkeypatch.setattr(automation.subprocess, "run", fake_run)
    monkeypatch.setattr(automation.time, "sleep", fake_sleep)
    _run_discovery(
        ("rh-mcp", "admin", "discover"),
        destination,
        "sha256:" + "a" * 64,
        diagnostic_log=diagnostic,
        retry_delays=(0.25,),
    )

    assert len(calls) == 2
    assert sleeps == [0.25]
    assert json.loads(destination.read_text()) == candidate_from_active()
    assert not diagnostic.exists()


@pytest.mark.parametrize("returncode", [2, 3, 4])
def test_operator_failures_do_not_retry_or_publish_private_detail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    diagnostic = tmp_path / "private/last-error.log"
    calls = 0

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return _completed(
            returncode,
            stdout=b"provider candidate must never be diagnosed",
            stderr=b"local-only-detail",
        )

    monkeypatch.setattr(automation.subprocess, "run", fake_run)
    with pytest.raises(AutomationError, match=f"failed with exit {returncode}") as caught:
        _run_discovery(
            ("rh-mcp", "admin", "discover"),
            tmp_path / "candidate.json",
            "sha256:" + "a" * 64,
            diagnostic_log=diagnostic,
            retry_delays=(0.0, 0.0),
        )

    assert calls == 1
    assert "local-only-detail" not in str(caught.value)
    assert diagnostic.stat().st_mode & 0o777 == 0o600
    assert "local-only-detail" in diagnostic.read_text()
    assert "provider candidate" not in diagnostic.read_text()


def test_stability_ignores_only_the_observation_clock(tmp_path: Path) -> None:
    first = candidate_from_active()
    second = copy.deepcopy(first)
    second["observed_at"] = "2026-08-13T08:01:00+00:00"
    assert stable_candidate_bytes(first) == stable_candidate_bytes(second)
    assert (
        require_stable_candidates(
            write_json(tmp_path / "one.json", first), write_json(tmp_path / "two.json", second)
        )
        == second
    )

    second["tools"][0]["description"] += " changed"
    with pytest.raises(AutomationError, match="disagreed"):
        require_stable_candidates(
            write_json(tmp_path / "one.json", first),
            write_json(tmp_path / "two.json", second),
        )


def test_classification_separates_refresh_from_permission_review() -> None:
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    unchanged = candidate_from_active()
    assert classify_candidate(unchanged, manifest_path).state == "no_drift"

    drifted = copy.deepcopy(unchanged)
    moved = drifted["tools"][0]["provider_tool_name"]
    drifted["tools"][0]["description"] += " changed"
    refresh = classify_candidate(drifted, manifest_path)
    assert refresh.state == "refresh"
    assert refresh.moved == (moved,)

    appeared = copy.deepcopy(unchanged)
    appeared["tools"].append(
        {
            "provider_tool_name": "provider_unreviewed_name",
            "description": "unreviewed",
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": None,
            "annotations": {},
        }
    )
    review = classify_candidate(appeared, manifest_path)
    assert review.state == "review_required"
    assert review.added_count == 1
    assert "provider_unreviewed_name" not in json.dumps(review.to_json_dict())


def _minimal_refresh_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src/rh_mcp/manifests").mkdir(parents=True)
    (root / "tests").mkdir()
    source_manifest = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    (root / "src/rh_mcp/manifests/read-manifest.json").write_text(
        source_manifest.read_text(encoding="utf-8"), encoding="utf-8"
    )
    digest = load_active_manifest().digest
    (root / "pyproject.toml").write_text(
        '[project]\nname = "rh-mcp"\nversion = "0.3.0"\n', encoding="utf-8"
    )
    (root / "uv.lock").write_text(
        '[[package]]\nname = "rh-mcp"\nversion = "0.3.0"\n', encoding="utf-8"
    )
    (root / "tests/test_manifest.py").write_text(
        f'    SHIPPED_DIGEST = "{digest}"\n', encoding="utf-8"
    )
    (root / "README.md").write_text(
        "before\n<!-- manifest-automation:current-start -->\nold\n"
        "<!-- manifest-automation:current-end -->\nafter\n",
        encoding="utf-8",
    )
    (root / "DESIGN.md").write_text(
        "before\n<!-- manifest-automation:current-start -->\nold\n"
        "<!-- manifest-automation:current-end -->\nafter\n",
        encoding="utf-8",
    )
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [0.3.0] — 2026-08-12\nold\n\n"
        "<!-- manifest-automation:release-links-start -->\n"
        "[Unreleased]: https://github.com/likefudan/rh-mcp/compare/v0.3.0...HEAD\n"
        "[0.3.0]: https://github.com/likefudan/rh-mcp/compare/v0.2.0...v0.3.0\n"
        "<!-- manifest-automation:release-links-end -->\n"
        "[0.2.0]: old\n",
        encoding="utf-8",
    )
    return root


def test_prepare_refresh_bumps_patch_and_carries_every_decision(tmp_path: Path) -> None:
    root = _minimal_refresh_repo(tmp_path)
    before = load_manifest_file(root / "src/rh_mcp/manifests/read-manifest.json")
    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)
    report = tmp_path / "report.md"

    assert prepare_refresh(candidate_path, root, report) == "0.3.1"
    after = load_manifest_file(root / "src/rh_mcp/manifests/read-manifest.json")
    old = {entry.provider_tool_name: entry for entry in before.entries}
    for entry in after.entries:
        prior = old[entry.provider_tool_name]
        assert (entry.capability, entry.disposition, entry.mutates, entry.rationale) == (
            prior.capability,
            prior.disposition,
            prior.mutates,
            prior.rationale,
        )
    assert 'version = "0.3.1"' in (root / "pyproject.toml").read_text()
    assert 'version = "0.3.1"' in (root / "uv.lock").read_text()
    assert after.digest in (root / "README.md").read_text()
    assert after.digest in (root / "CHANGELOG.md").read_text()
    assert "Reviewer decisions: unchanged" in report.read_text()


def test_release_notes_bind_the_manifest_and_checksums() -> None:
    manifest = {
        "manifest_version": "2026.08.13",
        "full_manifest_digest": "sha256:" + "a" * 64,
    }
    notes = render(manifest, "abc  wheel.whl\n")
    assert "`2026.08.13`" in notes
    assert manifest["full_manifest_digest"] in notes
    assert "abc  wheel.whl" in notes


def test_candidate_is_authenticated_ciphertext_before_artifact_upload(tmp_path: Path) -> None:
    candidate = write_json(tmp_path / "candidate.json", candidate_from_active())
    key = tmp_path / "key.pem"
    certificate = tmp_path / "certificate.pem"
    encrypted = tmp_path / "candidate.cms"
    decrypted = tmp_path / "decrypted.json"
    subprocess.run(
        (
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=test-observation",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ),
        check=True,
        capture_output=True,
    )
    seal_candidate(candidate, encrypted, certificate)
    assert not candidate.exists()
    assert encrypted.is_file()
    subprocess.run(
        (
            "openssl",
            "cms",
            "-decrypt",
            "-binary",
            "-inform",
            "DER",
            "-in",
            str(encrypted),
            "-recip",
            str(certificate),
            "-inkey",
            str(key),
            "-out",
            str(decrypted),
        ),
        check=True,
        capture_output=True,
    )
    assert json.loads(decrypted.read_text()) == candidate_from_active()


def test_no_workflow_runs_on_the_credential_bearing_mac() -> None:
    """The Mac is not a runner, so no branch can schedule code next to the token."""
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        jobs = path.read_text().split("jobs:", 1)[1]
        code = "\n".join(line for line in jobs.splitlines() if not line.lstrip().startswith("#"))
        assert "self-hosted" not in code, path.name
        assert "rh-mcp-probe" not in code, path.name
        assert "macos" not in code.lower(), path.name


def test_receiving_job_holds_no_secret_and_the_workflow_takes_no_pull_request() -> None:
    workflow = (ROOT / ".github/workflows/manifest-refresh.yml").read_text()
    trigger, jobs = workflow.split("jobs:", 1)
    receive, hosted = jobs.split("  prepare_refresh_pr:", 1)
    assert "pull_request" not in trigger.split("workflow_dispatch:", 1)[1]
    assert "runs-on: ubuntu-latest" in receive
    assert "secrets." not in receive
    assert "id-token" not in receive
    assert "contents: write" not in workflow
    assert "check-observation" in receive
    # Dispatch inputs reach the shell only through the environment, never by
    # being pasted into a script.
    for line in receive.splitlines():
        if "${{ inputs." in line:
            assert re.fullmatch(
                r"\s+(if: inputs\.state == .*|(ref|[A-Z_]+): \$\{\{ inputs\.\w+ \}\})", line
            ), line
    assert "steps.check.outputs.state" in receive
    assert "actions/create-github-app-token" in hosted
    assert "candidate.cms" in hosted
    assert "RH_MCP_OBSERVATION_DECRYPT_KEY" in hosted


class FakeGh:
    """Records `gh api` calls and answers object creation with a sha."""

    def __init__(self, manifest: bytes = b"") -> None:
        self.manifest = manifest
        self.calls: list[tuple[tuple[str, ...], Any]] = []

    def __call__(self, arguments: Any, stdin: bytes | None) -> bytes:
        payload = json.loads(stdin) if stdin else None
        self.calls.append((tuple(arguments), payload))
        if stdin is None:
            return self.manifest
        return json.dumps({"sha": f"sha{len(self.calls)}"}).encode()


DISPATCH_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
MANIFEST_BYTES = (ROOT / "src/rh_mcp/manifests/read-manifest.json").read_bytes()


def test_local_observation_reads_the_manifest_from_main_not_the_checkout(tmp_path: Path) -> None:
    gh = FakeGh(MANIFEST_BYTES)
    path = automation.fetch_main_manifest("likefudan/rh-mcp", tmp_path / "m.json", gh)
    assert path.stat().st_mode & 0o077 == 0
    assert load_manifest_file(path).digest == load_active_manifest().digest
    ((arguments, _),) = gh.calls
    assert arguments[-1] == (
        "repos/likefudan/rh-mcp/contents/src/rh_mcp/manifests/read-manifest.json?ref=main"
    )
    with pytest.raises(Exception):  # noqa: B017, PT011 - any manifest loading refusal
        automation.fetch_main_manifest("likefudan/rh-mcp", tmp_path / "bad.json", FakeGh(b"{}"))


def test_only_ciphertext_and_the_summary_reach_the_hand_off_branch(tmp_path: Path) -> None:
    import base64

    out = tmp_path / "observation"
    out.mkdir()
    (out / "candidate.cms").write_bytes(b"\x30\x82sealed")
    (out / "summary.json").write_text('{"state": "refresh"}')
    gh = FakeGh()
    branch = automation.publish_observation(out, "likefudan/rh-mcp", DISPATCH_ID, gh)
    assert branch == f"observation/{DISPATCH_ID}"
    endpoints = [arguments[3] for arguments, _ in gh.calls]
    assert endpoints == [
        f"repos/likefudan/rh-mcp/git/{kind}"
        for kind in ("blobs", "blobs", "trees", "commits", "refs")
    ]
    payloads = [payload for _, payload in gh.calls]
    assert base64.b64decode(payloads[0]["content"]) == b"\x30\x82sealed"
    assert [item["path"] for item in payloads[2]["tree"]] == ["candidate.cms", "summary.json"]
    assert payloads[3]["parents"] == [], "shares no history with main"
    assert payloads[4] == {"ref": f"refs/heads/observation/{DISPATCH_ID}", "sha": "sha4"}

    (out / "candidate.json").write_text("{}")
    refused = FakeGh()
    with pytest.raises(AutomationError, match="not sealed"):
        automation.publish_observation(out, "likefudan/rh-mcp", DISPATCH_ID, refused)
    assert refused.calls == []


def _observe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, gh: FakeGh
) -> dict[str, str]:
    summary = classify_candidate(candidate_from_active(), ROOT / automation.MANIFEST_REPO_PATH)
    summary = type(summary)(**{**summary.__dict__, "state": state})

    def fake_probe(**kwargs: Any) -> Any:
        assert kwargs["manifest_path"] == tmp_path / "main-manifest.json"
        out = kwargs["output_dir"]
        out.mkdir()
        (out / "candidate.cms").write_bytes(b"sealed")
        (out / "summary.json").write_text("{}")
        return summary

    monkeypatch.setattr(automation, "probe", fake_probe)
    monkeypatch.setattr(automation, "preflight_credential", lambda *a, **k: None)
    fields = tmp_path / "fields"
    automation.observe_locally(
        repository="likefudan/rh-mcp",
        dispatch_id=DISPATCH_ID,
        work_dir=tmp_path,
        fields_path=fields,
        settle_seconds=0,
        certificate=ROOT / ".github/manifest-observation-cert.pem",
        executable=tmp_path / "rh-mcp",
        review_dir=None,
        gh=gh,
    )
    return dict(line.split("=", 1) for line in fields.read_text().splitlines())


def test_no_drift_publishes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gh = FakeGh(MANIFEST_BYTES)
    fields = _observe(tmp_path, monkeypatch, "no_drift", gh)
    assert fields["state"] == "no_drift"
    assert fields["observation_branch"] == ""
    assert len(gh.calls) == 1, "only the manifest was read"


def test_drift_publishes_the_sealed_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fields = _observe(tmp_path, monkeypatch, "refresh", FakeGh(MANIFEST_BYTES))
    assert fields["state"] == "refresh"
    assert re.fullmatch(r"[0-9a-f]{16}", fields["surface_short"])
    assert fields["observation_branch"] == f"observation/{DISPATCH_ID}"


def test_a_failed_local_observation_leaves_probe_failed_for_the_trigger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AutomationError("credential store unreadable")

    monkeypatch.setattr(automation, "preflight_credential", refuse)
    fields = tmp_path / "fields"
    with pytest.raises(AutomationError):
        automation.observe_locally(
            repository="likefudan/rh-mcp",
            dispatch_id=DISPATCH_ID,
            work_dir=tmp_path,
            fields_path=fields,
            settle_seconds=0,
            certificate=ROOT / ".github/manifest-observation-cert.pem",
            executable=tmp_path / "rh-mcp",
            gh=FakeGh(MANIFEST_BYTES),
        )
    assert fields.read_text().splitlines()[0] == "state=probe_failed"
    for bad in ("not-a-uuid", DISPATCH_ID.upper()):
        with pytest.raises(AutomationError, match="UUID"):
            automation.observe_locally(
                repository="likefudan/rh-mcp",
                dispatch_id=bad,
                work_dir=tmp_path,
                fields_path=fields,
                settle_seconds=0,
                certificate=tmp_path / "c",
                executable=tmp_path / "rh-mcp",
                gh=FakeGh(),
            )


def test_the_hosted_job_accepts_only_the_observation_the_dispatch_named(tmp_path: Path) -> None:
    digest = "sha256:" + "ab" * 32
    short = "ab" * 8
    box = tmp_path / "observation"
    box.mkdir()
    (box / ".git").mkdir()
    (box / "candidate.cms").write_bytes(b"sealed")
    summary = {"state": "refresh", "provider_surface_digest": digest}
    write_json(box / "summary.json", summary)
    output = tmp_path / "out"
    automation.check_received_observation(box, "refresh", short, output)
    assert output.read_text() == f"state=refresh\nsurface_short={short}\n"

    with pytest.raises(AutomationError, match="does not match"):
        automation.check_received_observation(box, "review_required", short)
    with pytest.raises(AutomationError, match="different provider surface"):
        automation.check_received_observation(box, "refresh", "cd" * 8)
    with pytest.raises(AutomationError, match="only a refresh or a review"):
        automation.check_received_observation(box, "no_drift", short)
    (box / "run.sh").write_text("echo hi")
    with pytest.raises(AutomationError, match="unexpected files"):
        automation.check_received_observation(box, "refresh", short)
    (box / "run.sh").unlink()
    (box / "candidate.cms").unlink()
    (box / "candidate.cms").symlink_to(box / "summary.json")
    with pytest.raises(AutomationError, match="not a regular file"):
        automation.check_received_observation(box, "refresh", short)


def test_release_requires_bot_identity_current_approval_and_narrow_diff() -> None:
    coordinator = (ROOT / ".github/workflows/auto-release.yml").read_text()
    release = (ROOT / ".github/workflows/release.yml").read_text()
    assert "EXPECTED_BOT_LOGIN" in coordinator
    assert 'test "$decision" = "APPROVED"' in coordinator
    assert "scripts/verify_release_pr.py" in coordinator
    assert "git rev-parse" in coordinator
    assert "refusing to move or replace existing tag" in coordinator
    # Runs as refs/heads/main, so the tag-writing key can sit in an environment
    # that only main may use; a pull_request run could not read it there.
    trigger, jobs = coordinator.split("jobs:", 1)
    assert "push:\n    branches: [main]" in trigger
    assert "pull_request:" not in trigger
    find, tag = jobs.split("\n  tag:\n", 1)
    assert "secrets." not in find
    assert "environment: manifest-automation" in tag
    assert "needs.find.outputs.pr != ''" in tag
    assert ".merge_commit_sha == env.HEAD_SHA" in find
    assert "gh release create" in release
    assert "gh attestation verify" in release
    assert "release ref must be an annotated tag" in release
    assert "refusing to overwrite existing release" in release


# ---------------------------------------------------------------------------
# The credential preflight (`preflight-credential`)
#
# It exists because the probe path *cannot* report an unreadable credential.
# Measured on the probe runner: a locked keychain surfaced as a cancelled MCP
# handshake with exit 1 — the CLI's retryable-provider bucket — and three
# retries, while `auth-status` on the same machine returned exit 3 with the
# real reason. These tests pin that distinction, because the distinction is the
# entire value of the step.
# ---------------------------------------------------------------------------


def _fake_completed(returncode: int, stderr: bytes = b"") -> Any:
    return subprocess.CompletedProcess(args=["rh-mcp"], returncode=returncode, stderr=stderr)


def test_preflight_passes_and_clears_a_stale_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "private/preflight.log"
    log.parent.mkdir(parents=True)
    log.write_text("a failure from a previous run\n", encoding="utf-8")

    monkeypatch.setattr(automation.subprocess, "run", lambda *a, **k: _fake_completed(0))
    automation.preflight_credential(
        ("rh-mcp", "auth-status"), "sha256:" + "0" * 64, diagnostic_log=log
    )

    # A left-behind log would make the next operator debug the wrong failure.
    assert not log.exists()


def test_preflight_names_an_unreadable_credential_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 3 must be reported as a credential problem, not a provider one."""
    log = tmp_path / "private/preflight.log"
    monkeypatch.setattr(
        automation.subprocess,
        "run",
        lambda *a, **k: _fake_completed(
            3, b"reading the keychain credential failed with status 36"
        ),
    )

    with pytest.raises(AutomationError) as caught:
        automation.preflight_credential(
            ("rh-mcp", "auth-status"), "sha256:" + "0" * 64, diagnostic_log=log
        )

    message = str(caught.value)
    assert "credential store" in message
    assert "no provider call" in message
    # The public message must not carry the private detail it points at.
    assert "status 36" not in message
    assert "keychain" not in message


def test_preflight_does_not_call_an_unreadable_store_a_provider_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mutation this file exists to catch.

    Dropping the exit-3 branch leaves a message that reads as a generic
    failure, which is exactly the wording that sent an operator to the network
    for an afternoon. Assert the two classes produce *different* text.
    """
    log = tmp_path / "private/preflight.log"

    def message_for(returncode: int) -> str:
        monkeypatch.setattr(
            automation.subprocess, "run", lambda *a, **k: _fake_completed(returncode, b"detail")
        )
        with pytest.raises(AutomationError) as caught:
            automation.preflight_credential(
                ("rh-mcp", "auth-status"), "sha256:" + "0" * 64, diagnostic_log=log
            )
        return str(caught.value)

    unreadable = message_for(automation._CLI_CONFIGURATION_ERROR)
    other = message_for(1)

    assert unreadable != other
    assert "credential store" in unreadable
    assert "credential store" not in other


def test_preflight_writes_the_detail_privately(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = tmp_path / "private/preflight.log"
    monkeypatch.setattr(
        automation.subprocess, "run", lambda *a, **k: _fake_completed(3, b"the private reason")
    )

    with pytest.raises(AutomationError):
        automation.preflight_credential(
            ("rh-mcp", "auth-status"), "sha256:" + "0" * 64, diagnostic_log=log
        )

    assert "the private reason" in log.read_text(encoding="utf-8")
    assert log.stat().st_mode & 0o777 == 0o600


def test_the_configuration_exit_code_matches_the_gateway_contract() -> None:
    """A literal, checked against the source of truth rather than restated.

    If the CLI's exit contract moves, this fails here instead of silently
    reclassifying an unreadable credential as a retryable provider blip.
    """
    from rh_mcp.errors import EXIT_CODE_CONFIGURATION_ERROR

    assert automation._CLI_CONFIGURATION_ERROR == EXIT_CODE_CONFIGURATION_ERROR == 3


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )


def _tagged_repo(root: Path, *tags: str) -> None:
    """A real git repository carrying exactly `tags`."""
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "test")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    for tag in tags:
        _git(root, "tag", tag)


def test_the_comparison_link_names_a_tag_that_exists(tmp_path: Path) -> None:
    """The link used to assume every version bump becomes a tag.

    It does not. `0.3.1` and `0.3.2` were written into the changelog by this
    function and never released, so it emitted
    `compare/v0.3.2...v0.3.3` and `compare/v0.3.1...v0.3.2` — neither base
    exists, and GitHub answers both with a 404. A release record whose own
    diff link is dead is exactly the class of small false statement this
    repository spends its effort removing, so it is now a test rather than a
    convention.

    Here the source says `0.3.0` while the newest real tag is `v0.2.0`,
    reproducing that situation directly.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0")
    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)

    assert prepare_refresh(candidate_path, root, tmp_path / "report.md") == "0.3.1"

    changelog = (root / "CHANGELOG.md").read_text()
    assert "[0.3.1]: https://github.com/likefudan/rh-mcp/compare/v0.2.0...v0.3.1" in changelog
    assert "compare/v0.3.0...v0.3.1" not in changelog

    # Every base a *released* line compares from must be a tag that exists.
    #
    # `[Unreleased]` is deliberately excluded rather than overlooked: it reads
    # `compare/v{new}...HEAD`, and `v{new}` is the tag this refresh is
    # proposing, which correctly does not exist until the release workflow
    # creates it. Asserting over every line would have failed on that, which
    # is a check about the wrong thing.
    existing = subprocess.run(
        ["git", "-C", str(root), "tag", "--list"],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    ).stdout.split()
    # Both sides. The first version of this assertion captured only the base,
    # which is how a link whose *head* names a tag that was never cut passed
    # it — the exact defect this test is named for, checked on one half.
    released = re.findall(
        r"(?m)^\[(\d[^\]]*)\]: https://github\.com/likefudan/rh-mcp/compare/(\S+?)\.\.\.(\S+)$",
        changelog,
    )
    assert released, "no released comparison links were emitted at all"
    for name, base, head in released:
        assert base in existing, f"[{name}] base {base}"
        # The newest line's head is the tag this refresh proposes, which
        # cannot exist yet. Every other retained line's head must.
        if name != "0.3.1":
            assert head in existing, f"[{name}] head {head}"


def test_it_falls_back_when_the_repository_has_no_tags(tmp_path: Path) -> None:
    """A tagless checkout must still produce the shape the next run parses.

    `prepare_refresh` finds the previous link with a regex anchored on
    `...v{old_version}`, so emitting nothing, or something differently shaped,
    would break the following refresh rather than this one.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root)
    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)

    assert prepare_refresh(candidate_path, root, tmp_path / "report.md") == "0.3.1"
    assert (
        "[0.3.1]: https://github.com/likefudan/rh-mcp/compare/v0.3.0...v0.3.1"
        in (root / "CHANGELOG.md").read_text()
    )


def test_a_shallow_checkout_refuses_to_guess_the_comparison_base(tmp_path: Path) -> None:
    """The environment this script actually runs in fetches no tags.

    `actions/checkout` defaults to a depth-1 clone. A depth-1 clone of this
    repository reports `--is-shallow-repository true` and `git tag --list`
    returns nothing, so a resolver that fell back on "no tags found" would
    emit `compare/v{old_version}...` — the dangling link this whole change
    exists to prevent — in CI, silently, with every local test still green.

    "No tags" and "no tags visible from here" are different facts. The second
    one is not a licence to guess, so it raises.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0")
    # A later commit, so the tags sit behind HEAD. This matters: `git clone
    # --depth 1` *does* carry a tag that points at the commit it fetched, so a
    # repository whose only commit is also its tag would not reproduce the
    # situation at all — which is how the first version of this test passed
    # for the wrong reason.
    (root / "later.txt").write_text("later\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "later")

    # A depth-1 clone of that repository: shallow, and carrying no tags.
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{root}", str(shallow)],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    assert (
        subprocess.run(
            ["git", "-C", str(shallow), "rev-parse", "--is-shallow-repository"],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        ).stdout.strip()
        == "true"
    )
    assert automation._latest_existing_tag(shallow) is None

    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)

    with pytest.raises(AutomationError, match="shallow"):
        prepare_refresh(candidate_path, shallow, tmp_path / "report.md")


def test_a_tag_on_another_branch_is_not_the_comparison_base(tmp_path: Path) -> None:
    """Reachability, not recency across the whole repository.

    A tag on a branch this commit is not on describes a lineage that never
    led here, and a comparison link against it renders a diff that never
    happened. `v9.0.0` below is newer by every version ordering and sits on a
    sidetrack; the base must still be `v0.2.0`.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0")
    _git(root, "checkout", "-q", "-b", "sidetrack")
    (root / "sidetrack.txt").write_text("elsewhere\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "sidetrack")
    _git(root, "tag", "v9.0.0")
    _git(root, "checkout", "-q", "-")

    assert automation._latest_existing_tag(root) == "v0.2.0"

    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)

    assert prepare_refresh(candidate_path, root, tmp_path / "report.md") == "0.3.1"
    changelog = (root / "CHANGELOG.md").read_text()
    assert "[0.3.1]: https://github.com/likefudan/rh-mcp/compare/v0.2.0...v0.3.1" in changelog
    assert "v9.0.0" not in changelog


def test_the_shallow_refusal_leaves_the_tree_untouched(tmp_path: Path) -> None:
    """Refusing late is refusing after the damage.

    The guard first ran beside the link it feeds, at the end of the function,
    so a shallow checkout raised only once the manifest, `pyproject.toml`,
    `uv.lock`, `README.md`, `DESIGN.md`, `CHANGELOG.md` and the pinned test
    had all been rewritten. The run failed and the tree was still half
    refreshed, which is the worst of both outcomes.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0")
    (root / "later.txt").write_text("later\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "later")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{root}", str(shallow)],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    before = {
        path.relative_to(shallow): path.read_bytes()
        for path in sorted(shallow.rglob("*"))
        if path.is_file() and ".git" not in path.parts
    }
    assert before, "the fixture wrote nothing to compare"

    candidate = candidate_from_active()
    candidate["tools"][0]["description"] += " changed"
    candidate_path = write_json(tmp_path / "candidate.json", candidate)

    with pytest.raises(AutomationError, match="shallow"):
        prepare_refresh(candidate_path, shallow, tmp_path / "report.md")

    after = {
        path.relative_to(shallow): path.read_bytes()
        for path in sorted(shallow.rglob("*"))
        if path.is_file() and ".git" not in path.parts
    }
    assert after == before


def test_a_tag_that_is_not_a_version_is_never_the_comparison_base(tmp_path: Path) -> None:
    """`v*` matches more than versions, and `-v:refname` puts them first.

    `vnext` and `verified-build` both begin with `v`, sort ahead of every
    real release under `-v:refname`, and name nothing a diff can run from.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0", "vnext", "verified-build")

    assert automation._latest_existing_tag(root) == "v0.2.0"


def test_a_link_whose_release_never_happened_is_not_retained(tmp_path: Path) -> None:
    """Two refreshes without a release in between, which is the real history.

    A refresh writes `[{new}]: ...v{new}`, naming a tag that does not exist
    yet — correct, the release is pending. If that release is never cut, the
    line is carried into the next refresh and now names a tag that will never
    exist. That is exactly how `[0.3.1]` and `[0.3.2]` became 404s, and the
    fix for them was a hand edit; this is the code path that produced them.

    Review reproduced it against the supposedly fixed script: two automated
    refreshes regenerated `[0.3.4]` with a head of `v0.3.4` and nothing red.
    """
    root = _minimal_refresh_repo(tmp_path)
    _tagged_repo(root, "v0.1.0", "v0.2.0")

    for expected in ("0.3.1", "0.3.2"):
        candidate = candidate_from_active()
        candidate["tools"][0]["description"] += f" changed for {expected}"
        candidate_path = write_json(tmp_path / f"candidate-{expected}.json", candidate)
        assert prepare_refresh(candidate_path, root, tmp_path / "report.md") == expected

    changelog = (root / "CHANGELOG.md").read_text()
    existing = subprocess.run(
        ["git", "-C", str(root), "tag", "--list"],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    ).stdout.split()

    # `0.3.1` was never tagged, so after the second refresh its line is gone
    # rather than left pointing at a tag that will never exist.
    assert "[0.3.1]: " not in changelog

    # `[Unreleased]` too. It carried the same assumption one line above the
    # fix, and it is the only link here that cannot heal — a released line
    # dangles until the next refresh notices, `v{new}...HEAD` stays wrong
    # forever. This repository shipped it twice.
    unreleased = re.search(
        r"(?m)^\[Unreleased\]: https://github\.com/likefudan/rh-mcp/compare/(\S+)\.\.\.HEAD$",
        changelog,
    )
    assert unreleased is not None
    assert unreleased.group(1) in existing, f"[Unreleased] base {unreleased.group(1)}"
    for name, base, head in re.findall(
        r"(?m)^\[(\d[^\]]*)\]: https://github\.com/likefudan/rh-mcp/compare/(\S+?)\.\.\.(\S+)$",
        changelog,
    ):
        assert base in existing, f"[{name}] base {base}"
        if name != "0.3.2":  # the pending release
            assert head in existing, f"[{name}] head {head}"


# -- tool-set discovery and review routing ---------------------------------


def _widen_allowed(candidate: dict[str, Any], name: str = "get_portfolio") -> dict[str, Any]:
    tool = next(t for t in candidate["tools"] if t["provider_tool_name"] == name)
    tool["input_schema"]["properties"]["include_everything"] = {"type": "boolean"}
    return candidate


def test_a_widened_allowed_tool_is_a_review_not_a_refresh() -> None:
    """The 0.3.3 review's P2-2: a refresh carried `allowed` onto a widened write.

    The same observation now leaves the auto-merge path entirely.
    """
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    summary = classify_candidate(_widen_allowed(candidate_from_active()), manifest_path)
    assert summary.state == "review_required"
    assert summary.risky_moved_count == 1
    assert "get_portfolio" not in json.dumps(summary.to_json_dict())


def test_prepare_refresh_refuses_a_widened_allowed_tool(tmp_path: Path) -> None:
    root = _minimal_refresh_repo(tmp_path)
    candidate_path = write_json(
        tmp_path / "candidate.json", _widen_allowed(candidate_from_active())
    )
    with pytest.raises(AutomationError, match="review_required"):
        prepare_refresh(candidate_path, root, tmp_path / "report.md")


def test_refresh_report_carries_a_structured_schema_diff(tmp_path: Path) -> None:
    root = _minimal_refresh_repo(tmp_path)
    candidate = candidate_from_active()
    tool = next(t for t in candidate["tools"] if t["provider_tool_name"] == "get_portfolio")
    tool["description"] += " reworded"
    report = tmp_path / "report.md"
    prepare_refresh(write_json(tmp_path / "candidate.json", candidate), root, report)
    text = report.read_text()
    assert "Structured schema diff" in text
    assert "`get_portfolio` (allowed)" in text


def test_review_required_leaves_a_private_classified_review(tmp_path: Path) -> None:
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    candidate = candidate_from_active()
    candidate["tools"].append(
        {
            "provider_tool_name": "place_bond_order",
            "description": "unreviewed",
            "input_schema": {"type": "object", "properties": {"quantity": {"type": "number"}}},
            "output_schema": None,
            "annotations": {},
        }
    )
    candidate_path = write_json(tmp_path / "candidate.json", candidate)
    summary = classify_candidate(candidate, manifest_path)
    review_dir = tmp_path / "pending-review"

    destination = automation.write_private_review(
        review_dir, candidate_path, candidate, manifest_path, summary
    )

    assert destination.parent == review_dir
    assert destination.stat().st_mode & 0o777 == 0o700
    for name in ("review.md", "candidate.json", "decisions.json"):
        assert (destination / name).stat().st_mode & 0o777 == 0o600
    assert "place_bond_order` — trading" in (destination / "review.md").read_text()
    sheet = json.loads((destination / "decisions.json").read_text())
    assert sheet["added"]["place_bond_order"]["disposition"] == "denied"

    # A worksheet the owner has started is never overwritten by the next run.
    sheet["added"]["place_bond_order"]["rationale"] = "half written"
    (destination / "decisions.json").write_text(json.dumps(sheet))
    automation.write_private_review(review_dir, candidate_path, candidate, manifest_path, summary)
    assert "half written" in (destination / "decisions.json").read_text()


def test_public_marker_counts_risky_moves_without_names(tmp_path: Path) -> None:
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    summary = classify_candidate(_widen_allowed(candidate_from_active()), manifest_path)
    summary_path = tmp_path / "summary.json"
    automation.write_summary(summary_path, summary)
    marker = tmp_path / "marker.md"
    automation.write_review_marker(summary_path, marker, "https://example.invalid/run")
    text = marker.read_text()
    assert "widened or turned order/write-shaped: 1" in text
    assert "pending-review/" in text
    assert "get_portfolio" not in text


def test_upload_review_sends_bundle_and_candidate_over_https(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Outside Actions: the token file is used.
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    candidate = candidate_from_active()
    candidate["tools"].append(
        {
            "provider_tool_name": "get_bond_quotes",
            "description": "unreviewed",
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": None,
            "annotations": {"readOnlyHint": True},
        }
    )
    summary = classify_candidate(candidate, manifest_path)
    review_dir = tmp_path / "pending"
    automation.write_private_review(
        review_dir, write_json(tmp_path / "c.json", candidate), candidate, manifest_path, summary
    )
    short = summary.provider_surface_digest.split(":", 1)[1][:16]
    token = tmp_path / "token"
    token.write_text("secret\n")
    token.chmod(0o600)
    sent: list[Any] = []

    class Response:
        status = 201

        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def opener(request: Any, timeout: float) -> Response:
        sent.append(request)
        return Response()

    link = automation.upload_review(
        review_dir, short, manifest_path, "https://trading.llmat.dev", token, opener=opener
    )
    assert link == f"https://trading.llmat.dev/#/review/{short}"
    # The hosted job passes the candidate it decrypted; no review directory exists there.
    automation.upload_review(
        tmp_path / "absent",
        short,
        manifest_path,
        "https://trading.llmat.dev",
        token,
        opener=opener,
        candidate_path=tmp_path / "c.json",
    )
    assert json.loads(sent.pop().data) == json.loads(sent[0].data)
    (request,) = sent
    assert request.full_url == "https://trading.llmat.dev/api/upload"
    assert request.get_header("Authorization") == "Bearer secret"
    assert request.get_header("User-agent") == automation.UPLOAD_USER_AGENT
    body = json.loads(request.data)
    assert body["review_id"] == short
    assert body["bundle"]["added"][0]["name"] == "get_bond_quotes"

    with pytest.raises(AutomationError, match="https"):
        automation.upload_review(review_dir, short, manifest_path, "http://x", token, opener=opener)

    def refusing(request: Any, timeout: float) -> Response:
        raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)  # type: ignore[arg-type]

    with pytest.raises(AutomationError, match="HTTP 403"):
        automation.upload_review(
            review_dir, short, manifest_path, "https://trading.llmat.dev", token, opener=refusing
        )
    token.chmod(0o644)
    with pytest.raises(AutomationError, match="chmod 600"):
        automation.upload_review(
            review_dir, short, manifest_path, "https://trading.llmat.dev", token, opener=opener
        )


def test_upload_review_prefers_a_github_oidc_token_inside_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_path = ROOT / "src/rh_mcp/manifests/read-manifest.json"
    candidate = candidate_from_active()
    candidate["tools"].append(
        {
            "provider_tool_name": "get_bond_quotes",
            "description": "unreviewed",
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": None,
            "annotations": {"readOnlyHint": True},
        }
    )
    summary = classify_candidate(candidate, manifest_path)
    review_dir = tmp_path / "pending"
    automation.write_private_review(
        review_dir, write_json(tmp_path / "c.json", candidate), candidate, manifest_path, summary
    )
    short = summary.provider_surface_digest.split(":", 1)[1][:16]
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://gh.example/token?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime")
    sent: list[Any] = []

    class Response:
        status = 201

        def __init__(self, body: bytes = b"") -> None:
            self.body = body

        def read(self) -> bytes:
            return self.body

        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def opener(request: Any, timeout: float) -> Response:
        sent.append(request)
        if request.full_url.startswith("https://gh.example/"):
            return Response(json.dumps({"value": "a.b.c"}).encode())
        return Response()

    # No token file at all: the OIDC token is enough.
    automation.upload_review(
        review_dir,
        short,
        manifest_path,
        "https://trading.llmat.dev",
        tmp_path / "missing",
        opener=opener,
    )
    oidc, upload = sent
    assert oidc.full_url == (
        "https://gh.example/token?api-version=2.0&audience=https%3A%2F%2Ftrading.llmat.dev"
    )
    assert oidc.get_header("Authorization") == "Bearer runtime"
    assert upload.get_header("Authorization") == "Bearer a.b.c"


def test_review_site_jobs_prove_themselves_with_oidc_not_a_shared_secret() -> None:
    refresh = (ROOT / ".github/workflows/manifest-refresh.yml").read_text()
    review = refresh.split("  open_tool_set_review:", 1)[1]
    assert "id-token: write" in review
    assert "upload-review" in review
    assert "RH_MCP_REVIEW" not in review.replace("RH_MCP_REVIEW_SITE_URL", "")
    apply = (ROOT / ".github/workflows/manifest-review-apply.yml").read_text()
    assert "id-token: write" in apply
    assert "RH_MCP_REVIEW_CI_TOKEN" not in apply
