"""Safe automation around owner-assisted Robinhood tool discovery.

This file deliberately has two halves that run on different machines/jobs:

* ``observe-locally`` (which wraps ``probe``) runs on the credential-bearing
  Mac, started by the LaunchAgent from the owner's own checkout. It enumerates
  the provider surface, never invokes a tool, and hands GitHub only an
  encrypted bundle and a non-sensitive summary, on a short-lived branch.
* ``prepare-refresh`` runs on a GitHub-hosted runner.  It consumes that
  candidate and can edit a checkout, but it never has the Robinhood credential.

The Mac is not a GitHub Actions runner: no workflow, on any branch, can
schedule code onto the machine that holds the credential. What runs there is
the checkout the owner last pulled by hand.
The prepare half reuses ``refresh_manifest.py``, so it cannot invent or change
``capability``, ``disposition``, ``mutates`` or ``rationale`` decisions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from refresh_manifest import RefusedError, refresh  # noqa: E402
from tool_review import diff_surface, render_report  # noqa: E402

from rh_mcp.canonical import tool_metadata_digest, tool_schema_digest  # noqa: E402
from rh_mcp.manifest import (  # noqa: E402
    FULL_MANIFEST_DIGEST_FIELD,
    PACKAGED_MANIFEST_PATH,
    ObservedSurface,
    ObservedTool,
    load_manifest_file,
    provider_surface_digest,
)

# `errors.EXIT_CODE_CONFIGURATION_ERROR`. Held as a literal so a change to
# the gateway's exit contract breaks this script's test rather than silently
# reclassifying an unreadable credential as something an operator may ignore.
_CLI_CONFIGURATION_ERROR = 3

DEFAULT_DIAGNOSTIC_LOG = Path.home() / "Library/Logs/rh-mcp/manifest-refresh-last-error.log"
DEFAULT_REVIEW_DIR = Path.home() / "Library/Application Support/rh-mcp/pending-review"
DISCOVERY_RETRY_DELAYS = (5.0, 15.0)
MAX_DIAGNOSTIC_BYTES = 65_536

README_START = "<!-- manifest-automation:current-start -->"
README_END = "<!-- manifest-automation:current-end -->"
DESIGN_START = "<!-- manifest-automation:current-start -->"
DESIGN_END = "<!-- manifest-automation:current-end -->"
LINKS_START = "<!-- manifest-automation:release-links-start -->"
LINKS_END = "<!-- manifest-automation:release-links-end -->"


class AutomationError(RuntimeError):
    """A safe refusal that must stop automation."""


@dataclass(frozen=True)
class DriftSummary:
    state: str
    stable_candidate_sha256: str
    provider_surface_digest: str
    prior_tool_count: int
    observed_tool_count: int
    moved: tuple[str, ...] = ()
    added_count: int = 0
    removed_count: int = 0
    # Already-allowed tools whose schema widened or gained an order/destructive
    # shape. A same-set refresh would carry `allowed` onto them in silence —
    # the 0.3.3 review's P2-2 — so they turn the run into a review.
    risky_moved_count: int = 0

    def to_json_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "state": self.state,
            "stable_candidate_sha256": self.stable_candidate_sha256,
            "provider_surface_digest": self.provider_surface_digest,
            "prior_tool_count": self.prior_tool_count,
            "observed_tool_count": self.observed_tool_count,
            "moved_count": len(self.moved),
            "added_count": self.added_count,
            "removed_count": self.removed_count,
            "risky_moved_count": self.risky_moved_count,
        }
        # A changed-set observation is unreviewed provider data.  Do not put new
        # names in Actions output, logs, or the public draft marker.
        if self.state != "review_required":
            document["moved"] = list(self.moved)
        return document


def _load_candidate(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AutomationError(f"candidate is not readable JSON: {exc}") from None
    if not isinstance(document, dict) or document.get("candidate") is not True:
        raise AutomationError("document is not an `rh-mcp admin discover` candidate")
    if not isinstance(document.get("observed_at"), str):
        raise AutomationError("candidate has no observation timestamp")
    tools = document.get("tools")
    if not isinstance(tools, list) or not tools:
        raise AutomationError("candidate contains no tools")
    names: list[str] = []
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("provider_tool_name"), str):
            raise AutomationError("candidate contains a malformed tool")
        name = tool["provider_tool_name"]
        if not name:
            raise AutomationError("candidate contains an empty provider tool name")
        if not isinstance(tool.get("input_schema"), dict):
            raise AutomationError("candidate contains a tool without an input schema")
        if tool.get("description") is not None and not isinstance(tool["description"], str):
            raise AutomationError("candidate contains a non-string tool description")
        if tool.get("output_schema") is not None and not isinstance(tool["output_schema"], dict):
            raise AutomationError("candidate contains a malformed output schema")
        if tool.get("annotations") is not None and not isinstance(tool["annotations"], dict):
            raise AutomationError("candidate contains malformed annotations")
        names.append(name)
    if len(names) != len(set(names)):
        raise AutomationError("candidate contains duplicate provider tool names")
    return document


def stable_candidate_bytes(document: dict[str, Any]) -> bytes:
    """Canonical comparison payload, excluding only the observation clock."""
    payload = {key: value for key, value in document.items() if key != "observed_at"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def require_stable_candidates(first: Path, second: Path) -> dict[str, Any]:
    one = _load_candidate(first)
    two = _load_candidate(second)
    if stable_candidate_bytes(one) != stable_candidate_bytes(two):
        raise AutomationError(
            "two consecutive discoveries disagreed; refusing to open or update a PR"
        )
    return two


def _observed_surface(document: dict[str, Any]) -> ObservedSurface:
    return ObservedSurface(
        tools=tuple(
            ObservedTool(
                name=tool["provider_tool_name"],
                description=tool.get("description") or "",
                input_schema=tool["input_schema"],
                output_schema=tool.get("output_schema"),
                annotations=tool.get("annotations") or {},
            )
            for tool in document["tools"]
        ),
        complete=True,
    )


def classify_candidate(candidate: dict[str, Any], manifest_path: Path) -> DriftSummary:
    previous = load_manifest_file(manifest_path)
    prior = {entry.provider_tool_name: entry for entry in previous.entries}
    observed = {tool["provider_tool_name"]: tool for tool in candidate["tools"]}
    added = sorted(set(observed) - set(prior))
    removed = sorted(set(prior) - set(observed))
    surface_digest = provider_surface_digest(_observed_surface(candidate))
    fingerprint = hashlib.sha256(stable_candidate_bytes(candidate)).hexdigest()
    if added or removed:
        return DriftSummary(
            state="review_required",
            stable_candidate_sha256=fingerprint,
            provider_surface_digest=surface_digest,
            prior_tool_count=len(prior),
            observed_tool_count=len(observed),
            added_count=len(added),
            removed_count=len(removed),
        )

    risky = [c.name for c in diff_surface(candidate, manifest_path).of("changed") if c.risk]
    if risky:
        return DriftSummary(
            state="review_required",
            stable_candidate_sha256=fingerprint,
            provider_surface_digest=surface_digest,
            prior_tool_count=len(prior),
            observed_tool_count=len(observed),
            risky_moved_count=len(risky),
        )

    moved = tuple(
        name
        for name in sorted(observed)
        if tool_schema_digest(
            name, observed[name]["input_schema"], observed[name].get("output_schema")
        )
        != prior[name].schema_digest
        or tool_metadata_digest(
            observed[name].get("description") or "", observed[name].get("annotations") or {}
        )
        != prior[name].metadata_digest
    )
    return DriftSummary(
        state="refresh" if moved else "no_drift",
        stable_candidate_sha256=fingerprint,
        provider_surface_digest=surface_digest,
        prior_tool_count=len(prior),
        observed_tool_count=len(observed),
        moved=moved,
    )


def _private_write(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise AutomationError(f"refusing to write through symlink: {path}")
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def write_summary(path: Path, summary: DriftSummary) -> None:
    _private_write(path, json.dumps(summary.to_json_dict(), indent=2) + "\n")


def _diagnostic_text(attempts: Sequence[tuple[int, bytes]]) -> str:
    sections: list[str] = []
    for attempt, (returncode, stderr) in enumerate(attempts, start=1):
        detail = stderr[-MAX_DIAGNOSTIC_BYTES:].decode("utf-8", errors="replace")
        if len(stderr) > MAX_DIAGNOSTIC_BYTES:
            detail = "[earlier diagnostic bytes truncated]\n" + detail
        sections.append(f"attempt={attempt} exit_code={returncode}\n{detail.rstrip()}\n")
    return "\n".join(sections)


def _clear_diagnostic(path: Path) -> None:
    if path.is_symlink():
        raise AutomationError(f"refusing to remove a symlinked local diagnostic: {path}")
    if path.exists():
        if not path.is_file():
            raise AutomationError(f"local diagnostic is not a regular file: {path}")
        path.unlink()


# `rh-mcp status` and `admin discover` both open a provider session, so a
# credential the runner cannot read surfaces there as a cancelled handshake
# rather than as a credential error. Measured, not theorised: a locked keychain
# on the probe runner produced `exit_code=1` — the CLI's *retryable provider*
# bucket — three pointless retries, and the message "authenticated discovery
# failed", which sent the operator looking at the network for an afternoon. The
# same store, read by `auth-status` on the same runner in the same second,
# returned exit 3 with "reading the keychain credential failed with status 36".
#
# So the classification exists; the probe path just cannot reach it. This runs
# first, uses the one command that touches the credential store and nothing
# else, and keeps the distinction the retry logic already encodes.
CREDENTIAL_PREFLIGHT_LOG = Path.home() / "Library/Logs/rh-mcp/manifest-preflight-last-error.log"


def preflight_credential(
    command: Sequence[str],
    expected_digest: str,
    *,
    diagnostic_log: Path = CREDENTIAL_PREFLIGHT_LOG,
) -> None:
    """Prove the credential store is readable before any provider call.

    Public output names the *class* of failure and nothing else. `auth-status`
    is the gateway's own safe-diagnostics command and prints no secret, but it
    does print issuer, granted scope and expiry, and this log is world-readable
    on a public repository — so none of it is echoed here. The detail goes to
    the same kind of 0600 file on the credential-bearing runner that
    `_run_discovery` already uses.
    """
    env = os.environ.copy()
    env["RH_MCP_EXPECTED_MANIFEST_DIGEST"] = expected_digest
    completed = subprocess.run(
        command,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if completed.returncode == 0:
        _clear_diagnostic(diagnostic_log)
        return

    _private_write(diagnostic_log, _diagnostic_text([(completed.returncode, completed.stderr)]))
    # Exit 3 is `configuration_error`, which is what an unreadable credential
    # store returns. Naming it is the whole point: it is the difference between
    # "an operator must fix this machine" and "the provider is flaky".
    if completed.returncode == _CLI_CONFIGURATION_ERROR:
        raise AutomationError(
            "the credential store on this runner could not be read, so no provider call "
            f"was attempted; private details at {diagnostic_log}"
        )
    raise AutomationError(
        f"the credential preflight failed with exit {completed.returncode} before any "
        f"provider call; private details at {diagnostic_log}"
    )


def _run_discovery(
    command: Sequence[str],
    destination: Path,
    expected_digest: str,
    *,
    diagnostic_log: Path = DEFAULT_DIAGNOSTIC_LOG,
    retry_delays: Sequence[float] = DISCOVERY_RETRY_DELAYS,
) -> None:
    env = os.environ.copy()
    env["RH_MCP_EXPECTED_MANIFEST_DIGEST"] = expected_digest
    failed_attempts: list[tuple[int, bytes]] = []
    for attempt in range(len(retry_delays) + 1):
        completed = subprocess.run(
            command,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
        if completed.returncode == 0:
            _clear_diagnostic(diagnostic_log)
            break

        failed_attempts.append((completed.returncode, completed.stderr))
        _private_write(diagnostic_log, _diagnostic_text(failed_attempts))
        # Exit 1 is the CLI's safe runtime/provider bucket. Authentication (4),
        # configuration (3), and usage (2) need an operator, not blind retries.
        if completed.returncode != 1 or attempt == len(retry_delays):
            raise AutomationError(
                f"authenticated discovery failed with exit {completed.returncode}; "
                f"private details are on the credential-bearing runner at {diagnostic_log}"
            )
        time.sleep(retry_delays[attempt])
    else:  # pragma: no cover - the loop always breaks or raises
        raise AutomationError("authenticated discovery exhausted its attempts")

    try:
        text = completed.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise AutomationError("discovery output was not UTF-8 JSON") from None
    _private_write(destination, text)
    _load_candidate(destination)


def seal_candidate(candidate: Path, destination: Path, certificate: Path) -> None:
    """Encrypt a candidate before it leaves the public repository's Mac runner."""
    if not certificate.is_file():
        raise AutomationError("manifest observation encryption certificate is missing")
    completed = subprocess.run(
        (
            "openssl",
            "cms",
            "-encrypt",
            "-binary",
            "-aes-256-gcm",
            "-in",
            str(candidate),
            "-out",
            str(destination),
            "-outform",
            "DER",
            str(certificate),
        ),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AutomationError("candidate encryption failed; plaintext was not uploaded")
    destination.chmod(0o600)
    candidate.unlink()


def _surface_short(summary: DriftSummary) -> str:
    return summary.provider_surface_digest.split(":", 1)[1][:16]


def write_private_review(
    review_dir: Path,
    candidate_path: Path,
    candidate: dict[str, Any],
    manifest_path: Path,
    summary: DriftSummary,
) -> Path:
    """Leave the reviewer a readable diff on the credential-bearing Mac.

    The public Draft PR may not name unreviewed tools, which used to mean the
    owner learned *that* the surface changed and then had to rediscover *what*
    by hand. The plaintext observation is already on this machine; this writes
    the classified report, the candidate and a decision worksheet next to each
    other, owner-only, in a directory named by the same surface prefix as the
    Draft PR's branch. Nothing here leaves the machine.
    """
    from tool_review import build_worksheet  # local: keeps the probe import light

    destination = review_dir / _surface_short(summary)
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    if destination.is_symlink():
        raise AutomationError(f"refusing to write through symlink: {destination}")
    destination.chmod(0o700)
    diff = diff_surface(candidate, manifest_path)
    _private_write(destination / "review.md", render_report(diff, candidate))
    _private_write(destination / "candidate.json", candidate_path.read_text(encoding="utf-8"))
    worksheet = destination / "decisions.json"
    if not worksheet.exists():  # never overwrite a worksheet a human has started
        _private_write(
            worksheet,
            json.dumps(build_worksheet(diff, candidate), indent=2, ensure_ascii=False) + "\n",
        )
    return destination


def _site_origin(site_url: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(site_url)
    return f"{parts.scheme}://{parts.netloc}"


def _github_oidc_token(audience: str, open_url: Any) -> str | None:
    """A GitHub Actions OIDC token for ``audience``, or None outside Actions.

    Present only when the job has ``id-token: write``. The token is a signed,
    ten-minute statement of which repository, workflow and ref is running.
    """
    import urllib.parse
    import urllib.request

    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        return None
    request = urllib.request.Request(
        url + ("&" if "?" in url else "?") + "audience=" + urllib.parse.quote(audience, safe=""),
        headers={"Authorization": f"Bearer {bearer}", "Accept": "application/json"},
    )
    try:
        with open_url(request, timeout=30) as response:
            value = json.loads(response.read()).get("value")
    except Exception as exc:  # noqa: BLE001 - reported by class only
        reason = type(exc).__name__
        raise AutomationError(f"could not obtain a GitHub OIDC token ({reason})") from None
    if not isinstance(value, str) or value.count(".") != 2:
        raise AutomationError("GitHub returned no OIDC token")
    return value


DEFAULT_UPLOAD_TOKEN = Path.home() / "Library/Application Support/rh-mcp/review-upload-token"
MAX_UPLOAD_BYTES = 8 * 1024 * 1024
UPLOAD_USER_AGENT = "rh-mcp-review-upload"


def upload_review(
    review_dir: Path,
    surface_short: str,
    manifest_path: Path,
    site_url: str,
    token_path: Path = DEFAULT_UPLOAD_TOKEN,
    *,
    opener: Any = None,
    candidate_path: Path | None = None,
) -> str:
    """Send the classified review to the web review site, over HTTPS only.

    Runs in the GitHub-hosted half of manifest-refresh.yml, on the candidate
    it has just decrypted (``candidate_path``). The job proves itself with a
    short-lived OIDC token minted for the site, which accepts it only from
    that workflow on main, on a GitHub-hosted runner. Outside Actions a token
    file (0600) is used instead. The upload can only *add* a pending review;
    it cannot approve or read approvals. The candidate travels with the bundle
    because the approval workflow needs it after the observation is gone.
    """
    import urllib.error
    import urllib.request

    from tool_review import build_bundle

    if not site_url.startswith("https://"):
        raise AutomationError("the review site must be an https:// URL")
    if not re.fullmatch(r"[0-9a-f]{16}", surface_short):
        raise AutomationError("surface id must be 16 lowercase hex characters")
    open_url = opener or urllib.request.urlopen
    token = _github_oidc_token(_site_origin(site_url), open_url)
    if token is None:
        if token_path.is_symlink() or not token_path.is_file():
            raise AutomationError(f"no review upload token at {token_path}")
        if token_path.stat().st_mode & 0o077:
            raise AutomationError(f"{token_path} must be readable by its owner only (chmod 600)")
        token = token_path.read_text(encoding="utf-8").strip()
    if candidate_path is None:
        candidate_path = review_dir / surface_short / "candidate.json"
    candidate = _load_candidate(candidate_path)
    from tool_review import diff_surface as _diff

    body = json.dumps(
        {
            "review_id": surface_short,
            "bundle": build_bundle(_diff(candidate, manifest_path), candidate),
            "candidate": candidate,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    if len(body) > MAX_UPLOAD_BYTES:
        raise AutomationError("review bundle is larger than the site accepts")
    request = urllib.request.Request(
        site_url.rstrip("/") + "/api/upload",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            # Cloudflare's Browser Integrity Check refuses urllib's default
            # "Python-urllib/3.x" before the Worker ever sees the request.
            "User-Agent": UPLOAD_USER_AGENT,
        },
    )
    try:
        with open_url(request, timeout=30) as response:
            status = getattr(response, "status", 200)
    except urllib.error.HTTPError as exc:
        # The status code is safe to report; the body never is.
        raise AutomationError(f"review upload failed with HTTP {exc.code}") from None
    except Exception as exc:  # noqa: BLE001 - reported by class only, never the body
        raise AutomationError(f"review upload failed ({type(exc).__name__})") from None
    if status not in (200, 201):
        raise AutomationError(f"review upload failed with HTTP {status}")
    return site_url.rstrip("/") + f"/#/review/{surface_short}"


def probe(
    *,
    manifest_path: Path,
    output_dir: Path,
    settle_seconds: float,
    command: Sequence[str],
    certificate: Path,
    diagnostic_log: Path = DEFAULT_DIAGNOSTIC_LOG,
    retry_delays: Sequence[float] = DISCOVERY_RETRY_DELAYS,
    review_dir: Path | None = None,
) -> DriftSummary:
    previous = load_manifest_file(manifest_path)
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    output_dir.chmod(0o700)
    first = output_dir / "candidate-first.json"
    stable = output_dir / "candidate.json"
    _run_discovery(
        command,
        first,
        previous.digest,
        diagnostic_log=diagnostic_log,
        retry_delays=retry_delays,
    )
    if settle_seconds:
        time.sleep(settle_seconds)
    _run_discovery(
        command,
        stable,
        previous.digest,
        diagnostic_log=diagnostic_log,
        retry_delays=retry_delays,
    )
    candidate = require_stable_candidates(first, stable)
    summary = classify_candidate(candidate, manifest_path)
    write_summary(output_dir / "summary.json", summary)
    if summary.state == "review_required" and review_dir is not None:
        write_private_review(review_dir, stable, candidate, manifest_path, summary)
    first.unlink()
    seal_candidate(stable, output_dir / "candidate.cms", certificate)
    return summary


# --- the Mac's side of a refresh, without a GitHub Actions runner ------------

MANIFEST_REPO_PATH = "src/rh_mcp/manifests/read-manifest.json"
OBSERVATION_BRANCH_PREFIX = "observation/"
_DISPATCH_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
MAX_MANIFEST_BYTES = 16 * 1024 * 1024

GhRunner = Callable[[Sequence[str], bytes | None], bytes]


def _run_gh(arguments: Sequence[str], stdin: bytes | None = None) -> bytes:
    """Run the owner's authenticated `gh`; report failure by exit code only."""
    try:
        completed = subprocess.run(
            ("gh", *arguments), input=stdin, capture_output=True, check=False, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AutomationError(f"gh could not be run ({type(exc).__name__})") from None
    if completed.returncode != 0:
        raise AutomationError(f"gh {arguments[0]} failed with exit {completed.returncode}")
    return completed.stdout


def fetch_main_manifest(repository: str, destination: Path, gh: GhRunner = _run_gh) -> Path:
    """Write the reviewed manifest as it is on `main` right now.

    The checkout this runs from is only as new as the owner's last pull, and a
    probe against its manifest would report every refresh since then as drift.
    The manifest is data: it is loaded and digest-checked like any other, and
    nothing in it is executed.
    """
    raw = gh(
        (
            "api",
            "-H",
            "Accept: application/vnd.github.raw+json",
            f"repos/{repository}/contents/{MANIFEST_REPO_PATH}?ref=main",
        ),
        None,
    )
    if len(raw) > MAX_MANIFEST_BYTES:
        raise AutomationError("the manifest on main is implausibly large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise AutomationError("the manifest on main is not UTF-8") from None
    _private_write(destination, text)
    load_manifest_file(destination)
    return destination


def _gh_json(gh: GhRunner, endpoint: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    raw = gh(
        ("api", "-X", "POST", endpoint, "--input", "-"),
        json.dumps(payload).encode("utf-8"),
    )
    try:
        answer = json.loads(raw)
    except ValueError:
        raise AutomationError("GitHub answered with something that is not JSON") from None
    if not isinstance(answer, dict) or not isinstance(answer.get("sha"), str):
        raise AutomationError("GitHub did not return the object it was asked to create")
    return answer


def publish_observation(
    output_dir: Path, repository: str, dispatch_id: str, gh: GhRunner = _run_gh
) -> str:
    """Put the sealed bundle on a short-lived branch and return its name.

    Only ciphertext and the safe summary go up, as one parentless commit, so
    the branch shares no history with `main` and starts no workflow. The
    trigger deletes it when the dispatched run has finished.
    """
    import base64

    sealed = output_dir / "candidate.cms"
    summary = output_dir / "summary.json"
    if (output_dir / "candidate.json").exists() or not sealed.is_file() or not summary.is_file():
        raise AutomationError("the observation is not sealed; nothing was published")
    base = f"repos/{repository}/git"
    blobs = {
        "candidate.cms": _gh_json(
            gh,
            f"{base}/blobs",
            {"encoding": "base64", "content": base64.b64encode(sealed.read_bytes()).decode()},
        )["sha"],
        "summary.json": _gh_json(
            gh,
            f"{base}/blobs",
            {"encoding": "utf-8", "content": summary.read_text(encoding="utf-8")},
        )["sha"],
    }
    tree = _gh_json(
        gh,
        f"{base}/trees",
        {
            "tree": [
                {"path": name, "mode": "100644", "type": "blob", "sha": sha}
                for name, sha in sorted(blobs.items())
            ]
        },
    )["sha"]
    commit = _gh_json(
        gh,
        f"{base}/commits",
        {"message": f"Encrypted manifest observation {dispatch_id}", "tree": tree, "parents": []},
    )["sha"]
    branch = OBSERVATION_BRANCH_PREFIX + dispatch_id
    gh(
        ("api", "-X", "POST", f"{base}/refs", "--input", "-"),
        json.dumps({"ref": f"refs/heads/{branch}", "sha": commit}).encode("utf-8"),
    )
    return branch


def _write_dispatch_fields(path: Path, fields: Mapping[str, str]) -> None:
    _private_write(path, "".join(f"{key}={value}\n" for key, value in fields.items()))


def observe_locally(
    *,
    repository: str,
    dispatch_id: str,
    work_dir: Path,
    fields_path: Path,
    settle_seconds: float,
    certificate: Path,
    executable: Path,
    review_dir: Path | None = DEFAULT_REVIEW_DIR,
    gh: GhRunner = _run_gh,
) -> str:
    """One discovery on this Mac; write what the trigger passes to the workflow.

    `fields_path` always ends up holding a `state`. A failure writes
    `probe_failed`, so the trigger can still record the attempt on GitHub and
    the daily attempt limit keeps counting.
    """
    if not _REPOSITORY.fullmatch(repository):
        raise AutomationError("repository must look like owner/name")
    if not _DISPATCH_ID.fullmatch(dispatch_id):
        raise AutomationError("dispatch id must be a lowercase UUID")
    fields = {"state": "probe_failed", "surface_short": "", "observation_branch": ""}
    _write_dispatch_fields(fields_path, fields)
    manifest_path = fetch_main_manifest(repository, work_dir / "main-manifest.json", gh)
    preflight_credential((str(executable), "auth-status"), load_manifest_file(manifest_path).digest)
    output_dir = work_dir / "observation"
    summary = probe(
        manifest_path=manifest_path,
        output_dir=output_dir,
        settle_seconds=settle_seconds,
        command=(str(executable), "admin", "discover"),
        certificate=certificate,
        review_dir=review_dir,
    )
    fields["surface_short"] = _surface_short(summary)
    if summary.state != "no_drift":
        fields["observation_branch"] = publish_observation(output_dir, repository, dispatch_id, gh)
    fields["state"] = summary.state
    _write_dispatch_fields(fields_path, fields)
    return summary.state


def check_received_observation(
    directory: Path, state: str, surface_short: str, github_output: Path | None = None
) -> None:
    """The hosted job's check that the branch holds what the dispatch claimed."""
    if state not in {"refresh", "review_required"}:
        raise AutomationError("only a refresh or a review carries an observation")
    names = sorted(path.name for path in directory.iterdir() if path.name != ".git")
    if names != ["candidate.cms", "summary.json"]:
        raise AutomationError("the observation branch holds unexpected files")
    for name in names:
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise AutomationError(f"{name} is not a regular file")
    try:
        summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
        digest = str(summary["provider_surface_digest"])
        claimed = summary["state"]
    except (OSError, ValueError, KeyError, TypeError):
        raise AutomationError("the observation summary is unreadable") from None
    if claimed != state or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise AutomationError("the observation summary does not match the dispatch")
    if digest.split(":", 1)[1][:16] != surface_short:
        raise AutomationError("the observation is for a different provider surface")
    if github_output is not None:
        with github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"state={state}\nsurface_short={surface_short}\n")


def _read_version(pyproject: Path) -> str:
    match = re.search(r"(?m)^version = \"(\d+\.\d+\.\d+)\"$", pyproject.read_text(encoding="utf-8"))
    if match is None:
        raise AutomationError("pyproject has no single literal project version")
    return match.group(1)


def _next_patch(version: str) -> str:
    major, minor, patch = (int(part) for part in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise AutomationError(f"expected exactly one update target in {path}: {old!r}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def _replace_marked(path: Path, start: str, end: str, body: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(start) != 1 or text.count(end) != 1:
        raise AutomationError(f"missing or duplicate automation markers in {path}")
    before, rest = text.split(start, 1)
    _, after = rest.split(end, 1)
    path.write_text(f"{before}{start}\n{body.rstrip()}\n{end}{after}", encoding="utf-8")


def _bump_uv_lock(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    target = f'[[package]]\nname = "rh-mcp"\nversion = "{old}"'
    replacement = f'[[package]]\nname = "rh-mcp"\nversion = "{new}"'
    if text.count(target) != 1:
        raise AutomationError("uv.lock does not contain the expected root package version")
    path.write_text(text.replace(target, replacement), encoding="utf-8")


def _changelog_entry(
    *, old_version: str, new_version: str, document: dict[str, Any], moved: tuple[str, ...]
) -> str:
    manifest_version = str(document["manifest_version"])
    digest = str(document[FULL_MANIFEST_DIGEST_FIELD])
    observed_day = str(document["observed_at"])[:10]
    names = ", ".join(f"`{name}`" for name in moved)
    return f"""## [{new_version}] — {observed_day}

### Manifest

#### `{manifest_version}` — automated provider refresh candidate

```
{digest}
```

The provider tool set and every reviewed `capability`, `disposition`, `mutates`
and `rationale` decision are unchanged from `{old_version}`. Two consecutive
authenticated discoveries returned byte-equivalent tool payloads after the
observation timestamp was removed. Provider-derived schema or metadata moved
for {names}.

The bot made no permission decision. Approval of the PR carrying this block is
the owner's review of the provider diff and authorizes the release coordinator
to merge, tag and publish this exact source.
"""


def _latest_existing_tag(repo_root: Path) -> str | None:
    """The newest `v*` tag reachable from HEAD, or None if there is none.

    The comparison link used to be built as `compare/v{old_version}...v{new}`,
    which assumes every version bump eventually becomes a tag. It does not:
    `0.3.1` and `0.3.2` were written into the changelog by this function and
    never released, so the links pointed at `v0.3.1` and `v0.3.2`, neither of
    which exists, and GitHub answers them with a 404. A release record whose
    own diff link is dead is the kind of small false statement this project
    spends its time removing.
    """
    completed = _git_or_fail(
        repo_root,
        # `--merged HEAD`: a tag on some other branch describes a lineage this
        # commit is not on, and a comparison link against it would render a
        # diff that never happened. Reachability is the property wanted, not
        # recency across the whole repository.
        "tag",
        "--list",
        # `v[0-9]*`, not `v*`: `-v:refname` sorts a non-version like `vnext`
        # or `verified-build` ahead of every real tag, and it would then be
        # chosen as the base.
        "v[0-9]*",
        "--merged",
        "HEAD",
        "--sort=-v:refname",
        what="resolve the newest release tag",
    )
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        tag = line.strip()
        if tag:
            return tag
    return None


def _is_shallow_checkout(repo_root: Path) -> bool:
    """Whether this checkout is one git deliberately truncated.

    `actions/checkout` defaults to a depth-1 clone, which fetches **no tags at
    all**. Left alone, `_latest_existing_tag` would find none there and fall
    back — silently emitting exactly the dangling comparison link it exists to
    prevent, in the one environment that actually runs this script, and with
    every local test still green. "No tags" and "no tags visible from here"
    are different facts and only one of them licenses a guess.
    """
    completed = _git_or_fail(
        repo_root, "rev-parse", "--is-shallow-repository", what="detect a shallow checkout"
    )
    return completed.returncode == 0 and completed.stdout.strip() == "true"


def _git_or_fail(repo_root: Path, *args: str, what: str) -> subprocess.CompletedProcess[str]:
    """Run git, turning an absent binary into an `AutomationError`.

    A non-zero exit is left to the caller — "not a repository" is a real
    answer and each caller decides what it means. `git` missing entirely is
    not an answer at all, and surfaced as `FileNotFoundError` it reads like a
    bug in this script rather than a machine without git on `PATH`.
    """
    try:
        return subprocess.run(
            ["git", "-C", str(repo_root), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            text=True,
        )
    except FileNotFoundError as exc:  # pragma: no cover - environment failure
        raise AutomationError(f"git is not available, so this run cannot {what}") from exc


def _tag_exists(repo_root: Path, tag: str) -> bool:
    """Whether `tag` resolves in this repository."""
    completed = _git_or_fail(
        repo_root, "rev-parse", "-q", "--verify", f"refs/tags/{tag}", what="check for a tag"
    )
    return completed.returncode == 0


def _comparison_base(repo_root: Path, old_version: str) -> str:
    """The tag a new release's comparison link runs from.

    Three cases, and they are different facts rather than one. A tag is
    found: use it. No tag and the checkout is shallow: refuse, because
    "no tags" and "no tags visible from here" are not the same claim and
    only the first licenses a guess. No tag and the checkout is whole:
    fall back to `v{old_version}`, which keeps the shape the next run's
    `old_link` regex is anchored on.
    """
    found = _latest_existing_tag(repo_root)
    if found is not None:
        return found
    if _is_shallow_checkout(repo_root):
        raise AutomationError(
            "this checkout is shallow, so no tag is visible and the comparison link "
            "would be a guess; fetch tags (actions/checkout fetch-depth: 0) and rerun"
        )
    return f"v{old_version}"


def _changed_section(report: str) -> str:
    marker = "## Changed tools"
    return report[report.index(marker) :].strip() if marker in report else "(none)"


def reseal_release_files(
    repo_root: Path,
    previous_digest: str,
    document: Mapping[str, Any],
    changelog_entry: Callable[[str, str], str],
    comparison_base: str,
) -> tuple[str, str]:
    """Bump the patch version and re-pin every document to `document`'s digest.

    Shared by the provider refresh and by the web review/permission paths, so
    a manifest change arrives as the same release-shaped diff whatever made
    it. Returns (old_version, new_version).
    """
    pyproject = repo_root / "pyproject.toml"
    old_version = _read_version(pyproject)
    new_version = _next_patch(old_version)
    _replace_once(pyproject, f'version = "{old_version}"', f'version = "{new_version}"')
    _bump_uv_lock(repo_root / "uv.lock", old_version, new_version)

    digest = str(document[FULL_MANIFEST_DIGEST_FIELD])
    manifest_version = str(document["manifest_version"])
    _replace_once(
        repo_root / "tests/test_manifest.py",
        f'    SHIPPED_DIGEST = "{previous_digest}"',
        f'    SHIPPED_DIGEST = "{digest}"',
    )

    readme_body = f"""The current source declares package version `v{new_version}` and carries
manifest `{manifest_version}`. Its full-manifest digest is:

```
{digest}
```

The version and digest belong to this source tree. A GitHub release exists only
after the tag workflow has completed; consumers should pin both values from the
same tagged artifact."""
    _replace_marked(repo_root / "README.md", README_START, README_END, readme_body)

    short = digest.split(":", 1)[1][:8]
    design_body = (
        f"The current source declares package `{new_version}` and carries manifest "
        f"`{manifest_version}` / `{short}…`. This statement is about source identity; "
        "publication is established only by a completed tag workflow and GitHub release."
    )
    _replace_marked(repo_root / "DESIGN.md", DESIGN_START, DESIGN_END, design_body)

    changelog = repo_root / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    old_link_match = re.search(
        rf"(?m)^\[{re.escape(old_version)}\]: https://github\.com/likefudan/"
        rf"rh-mcp/compare/v[^\s]+\.\.\.v{re.escape(old_version)}$",
        text,
    )
    if old_link_match is None:
        raise AutomationError("CHANGELOG has no exact comparison link for the current version")
    old_link = old_link_match.group(0)
    insertion_point = "## [Unreleased]\n"
    if text.count(insertion_point) != 1:
        raise AutomationError("CHANGELOG has no unique Unreleased insertion point")
    entry = changelog_entry(old_version, new_version)
    text = text.replace(insertion_point, f"{insertion_point}\n{entry}\n", 1)
    changelog.write_text(text, encoding="utf-8")
    # Compare from the newest tag that exists, not from `v{old_version}` — the
    # previous version may never have been released. Falling back to
    # `v{old_version}` when there are no tags at all keeps the shape the
    # `old_link` regex above expects on the next run.
    base = comparison_base
    # The retained line is dropped when its own head tag never appeared.
    #
    # Only the base was ever considered, and the head is the half that broke:
    # a refresh writes `[{new}]: ...v{new}`, naming a tag that does not exist
    # yet and correctly so, but if that release is never cut the line is
    # carried forward for one more refresh and then points at a tag that will
    # never exist. That is precisely how `[0.3.1]` and `[0.3.2]` became 404s.
    #
    # The newest line is exempt because its head is pending by construction.
    # If that release does not happen either, this same check drops it on the
    # following refresh, so the window heals itself rather than accumulating.
    retained = old_link
    old_head = re.search(r"\.\.\.(\S+)$", old_link)
    if old_head is not None and not _tag_exists(repo_root, old_head.group(1)):
        retained = ""
    # `[Unreleased]` runs from the same real tag, not from `v{new_version}`.
    #
    # It carried the identical assumption this change exists to remove, one
    # line above the fix, and it is the only link here that cannot heal: a
    # released line dangles until the next refresh notices the tag never
    # appeared, while `v{new_version}...HEAD` stays wrong forever. This
    # repository has already shipped it twice — `v0.3.1...HEAD` and
    # `v0.3.2...HEAD`, neither tag ever cut.
    #
    # Running from the newest existing release is also what the heading
    # means: work not yet in a release is everything since the last one, and
    # a version bumped in source but never tagged is unreleased too.
    links = (
        f"[Unreleased]: https://github.com/likefudan/rh-mcp/compare/{base}...HEAD\n"
        f"[{new_version}]: https://github.com/likefudan/rh-mcp/compare/"
        f"{base}...v{new_version}\n"
        f"{retained}"
    )
    _replace_marked(changelog, LINKS_START, LINKS_END, links)

    return old_version, new_version


def prepare_refresh(candidate_path: Path, repo_root: Path, report_path: Path) -> str:
    manifest_path = repo_root / "src/rh_mcp/manifests/read-manifest.json"
    previous = load_manifest_file(manifest_path)
    candidate = _load_candidate(candidate_path)
    summary = classify_candidate(candidate, manifest_path)
    if summary.state != "refresh":
        raise AutomationError(f"candidate is {summary.state}, not a same-set refresh")
    refresh_diff = diff_surface(candidate, manifest_path)

    # Resolved here, before a single file is written. It used to run at the
    # end, next to the link it feeds, so a shallow checkout raised only after
    # seven files had already been rewritten — a refusal that still left the
    # tree half-refreshed.
    comparison_base = _comparison_base(repo_root, _read_version(repo_root / "pyproject.toml"))

    try:
        document = refresh(candidate_path, manifest_path)
    except RefusedError as exc:
        raise AutomationError(str(exc)) from None
    manifest_path.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    old_version, new_version = reseal_release_files(
        repo_root,
        previous.digest,
        document,
        lambda old, new: _changelog_entry(
            old_version=old, new_version=new, document=document, moved=summary.moved
        ),
        comparison_base,
    )
    manifest_version = str(document["manifest_version"])
    digest = str(document[FULL_MANIFEST_DIGEST_FIELD])

    report = f"""# Automated manifest refresh

- Package: `{old_version}` → `{new_version}`
- Manifest: `{manifest_version}`
- Full digest: `{digest}`
- Provider surface: `{summary.provider_surface_digest}`
- Tool set: unchanged ({summary.observed_tool_count})
- Reviewer decisions: unchanged
- Changed entries: {", ".join(f"`{name}`" for name in summary.moved)}

Review the committed provider-schema diff. In particular, confirm that no
already-allowed tool gained a write or trading-shaped operation. The bot cannot
merge this PR; owner approval and all required checks remain mandatory.

No allowed tool's input widened, gained an order-ticket argument, lost
`readOnlyHint` or gained `destructiveHint`: any of those would have routed this
observation to a human review instead of a refresh.

<details><summary>Structured schema diff (already-reviewed tools only)</summary>

{_changed_section(render_report(refresh_diff, candidate))}
</details>
"""
    report_path.write_text(report, encoding="utf-8")
    return new_version


def write_review_marker(summary_path: Path, destination: Path, run_url: str) -> None:
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if summary.get("state") != "review_required":
        raise AutomationError("a review marker is only valid for a changed tool set")
    risky = summary.get("risky_moved_count", 0)
    short = str(summary["provider_surface_digest"]).split(":", 1)[1][:16]
    body = f"""# Provider tool-set review required

This Draft PR records a stable provider observation without publishing the
unreviewed tool names or schemas.

- Previous tool count: {summary["prior_tool_count"]}
- Observed tool count: {summary["observed_tool_count"]}
- Appeared: {summary["added_count"]}
- Disappeared: {summary["removed_count"]}
- Allowed tools widened or turned order/write-shaped: {risky}
- Candidate SHA-256: `{summary["stable_candidate_sha256"]}`
- Provider surface digest: `{summary["provider_surface_digest"]}`
- Encrypted Actions run: {run_url}

If the web review site is configured, review and sign this observation at
`<RH_MCP_REVIEW_SITE_URL>/#/review/{short}`; approving there opens the manifest
PR for you. Otherwise, the probe Mac holds a private, classified review in
`~/Library/Application Support/rh-mcp/pending-review/{short}/`:
`review.md` (diff, suggested category and risk flags per tool), the plaintext
`candidate.json`, and a `decisions.json` worksheet. Every suggestion is
`denied`; trading-shaped tools cannot be allowed. To finish:

```
uv run python scripts/tool_review.py apply candidate.json decisions.json --reviewer "<name>"
```

Or re-run `rh-mcp admin discover` locally and confirm its candidate hash
against this record first. This PR intentionally cannot auto-merge or
auto-release.
"""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(body, encoding="utf-8")


def _write_github_output(path: Path, summary: DriftSummary) -> None:
    safe = summary.to_json_dict()
    fields = {
        "state": safe["state"],
        "surface_short": str(safe["provider_surface_digest"]).split(":", 1)[1][:16],
        "added_count": safe["added_count"],
        "removed_count": safe["removed_count"],
        "moved_count": safe["moved_count"],
    }
    with path.open("a", encoding="utf-8") as stream:
        for key, value in fields.items():
            stream.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="manifest_automation")
    sub = parser.add_subparsers(dest="command", required=True)

    probe_parser = sub.add_parser("probe")
    probe_parser.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    probe_parser.add_argument("--output-dir", type=Path, required=True)
    probe_parser.add_argument("--settle-seconds", type=float, default=60.0)
    probe_parser.add_argument("--github-output", type=Path)
    probe_parser.add_argument("--diagnostic-log", type=Path, default=DEFAULT_DIAGNOSTIC_LOG)
    probe_parser.add_argument("--review-dir", type=Path, default=DEFAULT_REVIEW_DIR)
    probe_parser.add_argument(
        "--certificate",
        type=Path,
        default=REPO_ROOT / ".github/manifest-observation-cert.pem",
    )

    preflight = sub.add_parser("preflight-credential")
    preflight.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    preflight.add_argument("--diagnostic-log", type=Path, default=CREDENTIAL_PREFLIGHT_LOG)

    prepare = sub.add_parser("prepare-refresh")
    prepare.add_argument("--candidate", type=Path, required=True)
    prepare.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    prepare.add_argument("--report", type=Path, required=True)

    upload = sub.add_parser("upload-review")
    upload.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    upload.add_argument("--review-dir", type=Path, default=DEFAULT_REVIEW_DIR)
    upload.add_argument("--surface-short", required=True)
    upload.add_argument("--site-url", required=True)
    upload.add_argument("--token-file", type=Path, default=DEFAULT_UPLOAD_TOKEN)
    upload.add_argument("--candidate", type=Path, help="decrypted candidate to upload")

    local = sub.add_parser("observe-locally")
    local.add_argument("--repo", required=True)
    local.add_argument("--dispatch-id", required=True)
    local.add_argument("--work-dir", type=Path, required=True)
    local.add_argument("--fields-file", type=Path, required=True)
    local.add_argument("--settle-seconds", type=float, default=60.0)
    local.add_argument("--review-dir", type=Path, default=DEFAULT_REVIEW_DIR)
    local.add_argument(
        "--certificate",
        type=Path,
        default=REPO_ROOT / ".github/manifest-observation-cert.pem",
    )

    received = sub.add_parser("check-observation")
    received.add_argument("--directory", type=Path, required=True)
    received.add_argument("--state", required=True)
    received.add_argument("--surface-short", required=True)
    received.add_argument("--github-output", type=Path)

    marker = sub.add_parser("write-review-marker")
    marker.add_argument("--summary", type=Path, required=True)
    marker.add_argument("--destination", type=Path, required=True)
    marker.add_argument("--run-url", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "probe":
            executable = Path(sys.executable).with_name("rh-mcp")
            summary = probe(
                manifest_path=args.manifest,
                output_dir=args.output_dir,
                settle_seconds=args.settle_seconds,
                command=(str(executable), "admin", "discover"),
                certificate=args.certificate,
                diagnostic_log=args.diagnostic_log,
                review_dir=args.review_dir,
            )
            print(
                f"stable discovery: {summary.state}; prior={summary.prior_tool_count}; "
                f"observed={summary.observed_tool_count}; moved={len(summary.moved)}; "
                f"added={summary.added_count}; removed={summary.removed_count}; "
                f"risky_moved={summary.risky_moved_count}"
            )
            if args.github_output is not None:
                _write_github_output(args.github_output, summary)
        elif args.command == "preflight-credential":
            executable = Path(sys.executable).with_name("rh-mcp")
            preflight_credential(
                (str(executable), "auth-status"),
                load_manifest_file(args.manifest).digest,
                diagnostic_log=args.diagnostic_log,
            )
            print("credential store readable on this runner")
        elif args.command == "upload-review":
            link = upload_review(
                args.review_dir,
                args.surface_short,
                args.manifest,
                args.site_url,
                args.token_file,
                candidate_path=args.candidate,
            )
            print(f"review uploaded: {link}")
        elif args.command == "observe-locally":
            state = observe_locally(
                repository=args.repo,
                dispatch_id=args.dispatch_id,
                work_dir=args.work_dir,
                fields_path=args.fields_file,
                settle_seconds=args.settle_seconds,
                certificate=args.certificate,
                executable=Path(sys.executable).with_name("rh-mcp"),
                review_dir=args.review_dir,
            )
            print(f"local observation: {state}")
        elif args.command == "check-observation":
            check_received_observation(
                args.directory, args.state, args.surface_short, args.github_output
            )
            print(f"observation accepted: {args.state} {args.surface_short}")
        elif args.command == "prepare-refresh":
            version = prepare_refresh(args.candidate, args.repo_root, args.report)
            print(f"prepared same-set refresh for v{version}")
        else:
            write_review_marker(args.summary, args.destination, args.run_url)
    except (AutomationError, RefusedError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
