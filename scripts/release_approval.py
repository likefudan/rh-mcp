"""Verify a passkey-signed release request before a tag is created.

A release of rh-mcp is an annotated tag `vX.Y.Z` on a commit of `main`;
`release.yml` builds, attests and publishes whatever such a tag points at. The
owner can push that tag by hand, or ask for it on the review site
(`review-site/`, "发布"): the page shows the head of `main` and the version it
declares, and the owner signs exactly that pair with a passkey.

The site is not trusted here, in the same way as for web reviews
(`review_approval.py`). `.github/workflows/release-tag.yml` fetches the stored
request and this script decides whether it is worth a tag:

* the WebAuthn signature verifies against a key committed in
  `.github/reviewer-passkeys.json` on `main`, and covers the whole request;
* the request names this repository, is recent, and has no extra fields;
* the signed commit is on `main` (it is `main`'s head or an ancestor of it),
  so only code that already passed the rules for merging can be released;
* that commit's `pyproject.toml` declares the signed version and its
  `CHANGELOG.md` has a section for it;
* the version has no tag yet and is newer than every released version, so a
  request can neither move a tag nor re-release an old tree under a new name.

A stolen site, bucket or dispatch token can therefore replay a request (which
finds the tag already there) or withhold one. It cannot choose what is
released. What the passkey gains is the power to release what is already on
`main`; it gains no way to put anything there.

Usage (in `.github/workflows/release-tag.yml`):

    python scripts/release_approval.py verify --approval approval.json \\
        --repo "$GITHUB_REPOSITORY" --main origin/main
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from review_approval import (  # noqa: E402
    PASSKEYS_PATH,
    PasskeyRegistry,
    load_registry,
    verify_approval,
)
from tool_review import ReviewError  # noqa: E402

RELEASE_KIND = "release"
SIGNED_FIELDS = frozenset({"kind", "repo", "request_id", "version", "commit", "issued_at"})
# The site refuses a request older than 15 minutes. The run that verifies it
# starts later, so it allows for a queue and for one retried dispatch.
MAX_AGE = timedelta(hours=1)
MAX_SKEW = timedelta(minutes=2)

_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_REQUEST_ID = re.compile(r"[0-9a-f]{16}")
_ISSUED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z")
_DECLARED = re.compile(r'(?m)^version = "([0-9]+\.[0-9]+\.[0-9]+)"$')
_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, values validated before use
        ("git", "-C", str(repo), *args), capture_output=True, text=True, check=False
    )


def _version_tuple(version: str) -> tuple[int, int, int]:
    major, minor, patch = version.split(".")
    return int(major), int(minor), int(patch)


def check_request(signed: Mapping[str, Any], *, repo: str, now: datetime) -> None:
    """Refuse anything that is not a well-formed, recent request for `repo`."""
    if set(signed) != SIGNED_FIELDS:
        raise ReviewError(
            "a release request has exactly kind, repo, request_id, version, commit and issued_at"
        )
    if signed["kind"] != RELEASE_KIND:
        raise ReviewError("this approval is not a release request")
    if signed["repo"] != repo:
        raise ReviewError("the release request is for a different repository")
    for field, pattern in (
        ("request_id", _REQUEST_ID),
        ("version", _VERSION),
        ("commit", _COMMIT),
        ("issued_at", _ISSUED_AT),
    ):
        value = signed[field]
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise ReviewError(f"the release request has a malformed {field}")
    try:
        issued = datetime.fromisoformat(signed["issued_at"].replace("Z", "+00:00"))
    except ValueError:
        raise ReviewError("the release request has a malformed issued_at") from None
    if issued > now + MAX_SKEW or now - issued > MAX_AGE:
        raise ReviewError("the release request is stale; sign a new one")


def check_repository(signed: Mapping[str, Any], *, repo_dir: Path, main_ref: str) -> None:
    """Refuse unless the signed commit is on main and is that unreleased version."""
    commit = str(signed["commit"])
    version = str(signed["version"])
    if _git(repo_dir, "cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        raise ReviewError("the signed commit is not in this repository")
    if _git(repo_dir, "merge-base", "--is-ancestor", commit, main_ref).returncode != 0:
        raise ReviewError("the signed commit is not on main")

    pyproject = _git(repo_dir, "show", f"{commit}:pyproject.toml")
    declared = _DECLARED.search(pyproject.stdout) if pyproject.returncode == 0 else None
    if declared is None or declared.group(1) != version:
        raise ReviewError("the signed commit does not declare the signed version")
    changelog = _git(repo_dir, "show", f"{commit}:CHANGELOG.md")
    if changelog.returncode != 0 or not any(
        line.startswith(f"## [{version}]") for line in changelog.stdout.splitlines()
    ):
        raise ReviewError("the changelog at the signed commit has no section for this version")

    tags = _git(repo_dir, "tag", "--list", "v*")
    if tags.returncode != 0:
        raise ReviewError("could not list the existing tags")
    released = [tag for tag in tags.stdout.split() if _TAG.fullmatch(tag)]
    if f"v{version}" in released:
        raise ReviewError(f"v{version} already exists; a tag is never moved or replaced")
    newest = max((_version_tuple(tag[1:]) for tag in released), default=None)
    if newest is not None and _version_tuple(version) <= newest:
        raise ReviewError("the signed version is not newer than the latest release")


def verify_release(
    approval: Mapping[str, Any],
    registry: PasskeyRegistry,
    *,
    repo: str,
    repo_dir: Path,
    main_ref: str,
    now: datetime | None = None,
) -> tuple[str, str, str]:
    """Return (version, commit, signer name) for a request that may be tagged."""
    passkey = verify_approval(approval, registry)
    signed = approval["signed"]
    check_request(signed, repo=repo, now=now or datetime.now(UTC))
    check_repository(signed, repo_dir=repo_dir, main_ref=main_ref)
    return str(signed["version"]), str(signed["commit"]), passkey.name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="release_approval")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="check a signed release request against main")
    verify.add_argument("--approval", type=Path, required=True)
    verify.add_argument("--repo", required=True, help="owner/name the request must be for")
    verify.add_argument("--main", default="origin/main", help="ref the commit must be on")
    verify.add_argument("--repo-dir", type=Path, default=REPO_ROOT)
    verify.add_argument("--passkeys", type=Path, default=PASSKEYS_PATH)
    args = parser.parse_args(argv)

    try:
        approval = json.loads(args.approval.read_text(encoding="utf-8"))
        if not isinstance(approval, Mapping):
            raise ReviewError("the approval is not an object")
        version, commit, signer = verify_release(
            approval,
            load_registry(args.passkeys),
            repo=args.repo,
            repo_dir=args.repo_dir,
            main_ref=args.main,
        )
    except (ReviewError, OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"valid: {signer} asked to release v{version} at {commit}")
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with Path(output).open("a", encoding="utf-8") as handle:
            handle.write(f"version={version}\ncommit={commit}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
