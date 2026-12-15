"""Verify a passkey-signed web review and turn it into a reviewed manifest.

The review site (`review-site/`) lets the owner decide new or changed tools in
a browser. Its decision is only worth something if it cannot be forged by the
site itself, so the site is not trusted here:

* The reviewer signs the decisions with a passkey. The WebAuthn challenge is
  the SHA-256 of the canonical JSON of exactly what was decided — review id,
  candidate hash, base manifest digest and the decisions. The signature binds
  all of it to the reviewer's authenticator, with user verification.
* The public keys that may sign live in this repository
  (`.github/reviewer-passkeys.json`), added by a reviewed PR. A compromised
  site, Worker secret or storage bucket can withhold or replay a review; it
  cannot invent one, change one, or apply one to a different observation.
* After verification `tool_review.apply_decisions` recomputes the diff and the
  classification from the candidate and enforces every rule again: complete
  decisions, no trading-shaped tool allowed, write-shaped tools mutate.

The signature check uses the `openssl` CLI, like the observation encryption
in `manifest_automation.py`, so this adds no Python dependency.

Usage (in `.github/workflows/manifest-review-apply.yml`):

    uv run python scripts/review_approval.py apply \\
        --candidate candidate.json --approval approval.json \\
        --record-dir manifest-reviews
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from tool_review import (  # noqa: E402
    PERMISSION_CHANGE_KIND,
    ReviewError,
    apply_decisions,
    apply_permission_change,
    diff_surface,
    load_candidate,
    summarize_apply,
    worksheet_from_signed,
)

from rh_mcp.manifest import FULL_MANIFEST_DIGEST_FIELD, PACKAGED_MANIFEST_PATH  # noqa: E402

APPROVAL_FORMAT = "rh-mcp-review-approval/1"
PASSKEYS_PATH = REPO_ROOT / ".github/reviewer-passkeys.json"

# WebAuthn authenticator-data flags.
_FLAG_USER_PRESENT = 0x01
_FLAG_USER_VERIFIED = 0x04


def canonical_json(value: Any) -> bytes:
    """The byte form both sides hash. Mirrored by `canonicalJson` in the Worker."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise ReviewError("expected a base64url string")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class Passkey:
    credential_id: str
    name: str
    public_key_spki: bytes


@dataclass(frozen=True)
class PasskeyRegistry:
    rp_id: str
    origin: str
    passkeys: tuple[Passkey, ...]

    def find(self, credential_id: str) -> Passkey:
        for passkey in self.passkeys:
            if passkey.credential_id == credential_id:
                return passkey
        raise ReviewError("the approval was signed by a passkey that is not registered here")


def load_registry(path: Path = PASSKEYS_PATH) -> PasskeyRegistry:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReviewError(f"reviewer passkeys are not readable: {exc}") from None
    try:
        passkeys = tuple(
            Passkey(
                credential_id=str(item["credential_id"]),
                name=str(item["name"]),
                public_key_spki=base64.b64decode(item["public_key_spki"]),
            )
            for item in document["passkeys"]
        )
        registry = PasskeyRegistry(str(document["rp_id"]), str(document["origin"]), passkeys)
    except (KeyError, TypeError, ValueError) as exc:
        raise ReviewError(f"reviewer passkeys are malformed: {exc}") from None
    if not registry.passkeys:
        raise ReviewError("no reviewer passkey is registered; no web review can be accepted")
    return registry


def _verify_es256(spki_der: bytes, message: bytes, signature_der: bytes) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        key, sig, data = Path(tmp, "key.der"), Path(tmp, "sig.der"), Path(tmp, "data.bin")
        key.write_bytes(spki_der)
        sig.write_bytes(signature_der)
        data.write_bytes(message)
        completed = subprocess.run(
            (
                "openssl",
                "dgst",
                "-sha256",
                "-verify",
                str(key),
                "-keyform",
                "DER",
                "-signature",
                str(sig),
                str(data),
            ),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    return completed.returncode == 0


def verify_approval(approval: Mapping[str, Any], registry: PasskeyRegistry) -> Passkey:
    """Return the passkey that signed `approval`, or raise `ReviewError`."""
    if approval.get("format") != APPROVAL_FORMAT:
        raise ReviewError(f"approval format is not {APPROVAL_FORMAT}")
    signed = approval.get("signed")
    assertion = approval.get("assertion")
    if not isinstance(signed, Mapping) or not isinstance(assertion, Mapping):
        raise ReviewError("approval has no signed payload or no assertion")

    passkey = registry.find(str(assertion.get("credential_id")))
    authenticator_data = b64url_decode(assertion.get("authenticator_data", ""))
    client_data_json = b64url_decode(assertion.get("client_data_json", ""))
    signature = b64url_decode(assertion.get("signature", ""))

    try:
        client_data = json.loads(client_data_json)
    except ValueError:
        raise ReviewError("clientDataJSON is not JSON") from None
    if client_data.get("type") != "webauthn.get":
        raise ReviewError("assertion is not a WebAuthn authentication")
    if client_data.get("origin") != registry.origin:
        raise ReviewError("assertion was made for a different origin")
    if client_data.get("crossOrigin") is True:
        raise ReviewError("assertion was made in a cross-origin frame")
    expected_challenge = b64url_encode(hashlib.sha256(canonical_json(signed)).digest())
    if client_data.get("challenge") != expected_challenge:
        raise ReviewError("the signature does not cover these decisions")

    if len(authenticator_data) < 37:
        raise ReviewError("authenticator data is truncated")
    if authenticator_data[:32] != hashlib.sha256(registry.rp_id.encode("utf-8")).digest():
        raise ReviewError("assertion was made for a different relying party")
    flags = authenticator_data[32]
    if not flags & _FLAG_USER_PRESENT or not flags & _FLAG_USER_VERIFIED:
        raise ReviewError("assertion lacks user presence and verification")

    message = authenticator_data + hashlib.sha256(client_data_json).digest()
    if not _verify_es256(passkey.public_key_spki, message, signature):
        raise ReviewError("the passkey signature does not verify")
    return passkey


def apply_approval(
    candidate: Mapping[str, Any],
    approval: Mapping[str, Any],
    manifest_path: Path,
    registry: PasskeyRegistry,
) -> tuple[dict[str, Any], Passkey]:
    passkey = verify_approval(approval, registry)
    signed = approval["signed"]
    if "kind" in signed:
        raise ReviewError("this approval is not a tool review")
    diff = diff_surface(candidate, manifest_path)
    if signed.get("candidate_sha256") != diff.candidate_sha256:
        raise ReviewError("the approval is for a different observation")
    if signed.get("base_manifest_digest") != diff.manifest_digest:
        raise ReviewError("the approval was made against a different committed manifest")
    sheet = worksheet_from_signed(diff, signed)
    document = apply_decisions(candidate, sheet, manifest_path, reviewer=passkey.name)
    return document, passkey


def apply_permission_approval(
    approval: Mapping[str, Any], manifest_path: Path, registry: PasskeyRegistry
) -> tuple[dict[str, Any], Passkey]:
    passkey = verify_approval(approval, registry)
    signed = approval["signed"]
    if signed.get("kind") != PERMISSION_CHANGE_KIND:
        raise ReviewError("this approval is not a permission change")
    return apply_permission_change(manifest_path, signed, reviewer=passkey.name), passkey


def render_permission_record(
    approval: Mapping[str, Any], passkey: Passkey, document: Mapping[str, Any], summary: list[str]
) -> str:
    signed = approval["signed"]
    lines = [
        "# Web review: passkey-signed permission change",
        "",
        f"- Change: `{signed['change_id']}`",
        f"- Reviewer: {passkey.name} (passkey `{passkey.credential_id}`)",
        f"- Base manifest digest: `{signed['base_manifest_digest']}`",
        f"- New manifest digest: `{document[FULL_MANIFEST_DIGEST_FIELD]}`",
        "",
        "Only `disposition` changes; schemas and `mutates` are untouched. Re-verify the",
        "signature with `scripts/review_approval.py verify` against",
        "`.github/reviewer-passkeys.json`.",
        "",
        "| Tool | Now | Reason |",
        "|---|---|---|",
    ]
    for name, change in sorted(signed["changes"].items()):
        reason = str(change["rationale"]).strip().replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{name}` | {change['disposition']} | {reason} |")
    return "\n".join([*lines, "", "```", *summary, "```", ""])


def render_record(
    approval: Mapping[str, Any], passkey: Passkey, document: Mapping[str, Any], summary: list[str]
) -> str:
    signed = approval["signed"]
    return "\n".join(
        [
            "# Web review: passkey-signed tool decisions",
            "",
            f"- Review: `{signed['review_id']}`",
            f"- Reviewer: {passkey.name} (passkey `{passkey.credential_id}`)",
            f"- Candidate SHA-256: `{signed['candidate_sha256']}`",
            f"- Base manifest digest: `{signed['base_manifest_digest']}`",
            f"- New manifest digest: `{document[FULL_MANIFEST_DIGEST_FIELD]}`",
            "",
            "The decisions below were signed with the reviewer's passkey (WebAuthn, user",
            "verification required). The signed bytes are the canonical JSON of `signed`",
            "in the companion `.approval.json`; anyone can re-verify it against",
            "`.github/reviewer-passkeys.json` with `scripts/review_approval.py verify`.",
            "",
            "```",
            *summary,
            "```",
            "",
            "```json",
            json.dumps(signed["decisions"], indent=2, ensure_ascii=False, sort_keys=True),
            "```",
            "",
        ]
    )


def _write_outputs(
    args: argparse.Namespace,
    document: Mapping[str, Any],
    record_name: str,
    record: str,
    approval: Mapping[str, Any],
) -> None:
    args.manifest.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    args.record_dir.mkdir(parents=True, exist_ok=True)
    (args.record_dir / f"{record_name}.md").write_text(record, encoding="utf-8")
    (args.record_dir / f"{record_name}.approval.json").write_text(
        json.dumps(approval, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _reseal_permission_release(
    previous_text: str,
    manifest_path: Path,
    document: Mapping[str, Any],
    approval: Mapping[str, Any],
) -> None:
    """Carry a signed permission change into a release-shaped commit."""
    import manifest_automation
    import reseal_pins

    reseal_pins.reseal_test_pins(
        REPO_ROOT / "tests/test_manifest.py",
        previous_text,
        manifest_path.read_text(encoding="utf-8"),
    )
    signed = approval["signed"]
    previous_digest = json.loads(previous_text)[FULL_MANIFEST_DIGEST_FIELD]

    def entry(old_version: str, new_version: str) -> str:
        lines = "\n".join(
            f"- `{name}` → {change['disposition']}: {str(change['rationale']).strip()}"
            for name, change in sorted(signed["changes"].items())
        )
        return (
            f"## [{new_version}] — {str(document['reviewer']['reviewed_at'])[:10]}\n\n"
            "### Manifest\n\n"
            f"#### `{document['manifest_version']}` — passkey-signed permission change\n\n"
            f"```\n{document[FULL_MANIFEST_DIGEST_FIELD]}\n```\n\n"
            f"Only `disposition` moved, by web review `{signed['change_id']}` "
            f"(`manifest-reviews/perm-{signed['change_id']}.md`), relative to "
            f"`{old_version}`:\n\n{lines}\n"
        )

    manifest_automation.reseal_release_files(
        REPO_ROOT,
        previous_digest,
        document,
        entry,
        manifest_automation._comparison_base(
            REPO_ROOT, manifest_automation._read_version(REPO_ROOT / "pyproject.toml")
        ),
    )


def _review_changelog_entry(
    approval: Mapping[str, Any], document: Mapping[str, Any], summary: list[str]
) -> Callable[[str, str], str]:
    signed = approval["signed"]
    decisions = signed["decisions"]

    def entry(old_version: str, new_version: str) -> str:
        lines = []
        for name, d in sorted((decisions.get("added") or {}).items()):
            reason = str(d.get("rationale", "")).strip()
            lines.append(f"- new `{name}` → {d['disposition']}: {reason}")
        for name, d in sorted((decisions.get("changed_allowed") or {}).items()):
            reason = str(d.get("rationale", "")).strip()
            lines.append(f"- changed `{name}` → {d['action']}: {reason}")
        body = "\n".join(lines) or "- No tool needed a decision; schemas moved only."
        facts = "\n".join(f"- {line}" for line in summary if not line.startswith("Next:"))
        return (
            f"## [{new_version}] — {str(document['reviewer']['reviewed_at'])[:10]}\n\n"
            "### Manifest\n\n"
            f"#### `{document['manifest_version']}` — passkey-signed tool review\n\n"
            f"```\n{document[FULL_MANIFEST_DIGEST_FIELD]}\n```\n\n"
            f"Reviewed in the browser and passkey-signed by the owner (web review "
            f"`{signed['review_id']}`, `manifest-reviews/{signed['review_id']}.md`), "
            f"relative to `{old_version}`:\n\n{body}\n\n{facts}\n"
        )

    return entry


def _reseal_review_release(
    previous_text: str,
    manifest_path: Path,
    document: Mapping[str, Any],
    approval: Mapping[str, Any],
    summary: list[str],
) -> None:
    """Carry a signed tool review into a release-shaped commit."""
    import manifest_automation
    import reseal_pins

    reseal_pins.reseal_review_pins(
        REPO_ROOT / "tests/test_manifest.py",
        previous_text,
        manifest_path.read_text(encoding="utf-8"),
        approval["signed"]["decisions"],
    )
    manifest_automation.reseal_release_files(
        REPO_ROOT,
        json.loads(previous_text)[FULL_MANIFEST_DIGEST_FIELD],
        document,
        _review_changelog_entry(approval, document, summary),
        manifest_automation._comparison_base(
            REPO_ROOT, manifest_automation._read_version(REPO_ROOT / "pyproject.toml")
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="review_approval")
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="check a signed approval against registered passkeys")
    verify.add_argument("--approval", type=Path, required=True)
    verify.add_argument("--passkeys", type=Path, default=PASSKEYS_PATH)
    apply = sub.add_parser("apply", help="verify, then write the reviewed manifest and a record")
    apply.add_argument("--candidate", type=Path, required=True)
    apply.add_argument("--approval", type=Path, required=True)
    apply.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    apply.add_argument("--passkeys", type=Path, default=PASSKEYS_PATH)
    apply.add_argument("--record-dir", type=Path, required=True)
    apply.add_argument(
        "--reseal",
        action="store_true",
        help="also re-pin tests, bump the patch version and write the changelog",
    )
    perm = sub.add_parser(
        "apply-permissions", help="verify, then write a manifest with changed permissions"
    )
    perm.add_argument("--approval", type=Path, required=True)
    perm.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    perm.add_argument("--passkeys", type=Path, default=PASSKEYS_PATH)
    perm.add_argument("--record-dir", type=Path, required=True)
    perm.add_argument(
        "--reseal",
        action="store_true",
        help="also re-pin tests, bump the patch version and write the changelog",
    )
    args = parser.parse_args(argv)

    try:
        approval = json.loads(args.approval.read_text(encoding="utf-8"))
        registry = load_registry(args.passkeys)
        if args.command == "verify":
            passkey = verify_approval(approval, registry)
            print(f"valid: signed by {passkey.name} ({passkey.credential_id})")
            return 0
        if args.command == "apply-permissions":
            document, passkey = apply_permission_approval(approval, args.manifest, registry)
            summary = summarize_apply(args.manifest, document)
            if args.reseal:
                summary = [line for line in summary if not line.startswith(("Next:", "README,"))]
                summary.append(
                    "Release files (test pins, README/DESIGN, CHANGELOG, patch version) "
                    "are resealed in the same commit."
                )
            change_id = str(approval["signed"]["change_id"])
            if not (len(change_id) == 16 and all(c in "0123456789abcdef" for c in change_id)):
                raise ReviewError("change id must be 16 lowercase hex characters")
            record = render_permission_record(approval, passkey, document, summary)
            previous_text = args.manifest.read_text(encoding="utf-8")
            _write_outputs(args, document, f"perm-{change_id}", record, approval)
            if args.reseal:
                try:
                    _reseal_permission_release(previous_text, args.manifest, document, approval)
                except Exception as exc:  # noqa: BLE001 - the PR still records the decision
                    note = (
                        "\n> **Not re-pinned automatically:** "
                        f"{type(exc).__name__}: {exc}. Update `tests/test_manifest.py`, the "
                        "version and the changelog by hand before merging.\n"
                    )
                    record_path = args.record_dir / f"perm-{change_id}.md"
                    record_path.write_text(
                        record_path.read_text(encoding="utf-8") + note, encoding="utf-8"
                    )
                    print(f"::warning::automatic re-pin failed: {exc}", file=sys.stderr)
            print("\n".join(summary))
            return 0
        candidate = load_candidate(args.candidate)
        document, passkey = apply_approval(candidate, approval, args.manifest, registry)
        summary = summarize_apply(args.manifest, document)
        review_id = str(approval["signed"]["review_id"])
        if not review_id.isalnum():
            raise ReviewError("review id must be alphanumeric")
        previous_text = args.manifest.read_text(encoding="utf-8")
        plain_summary = list(summary)
        if args.reseal:
            summary = [line for line in summary if not line.startswith(("Next:", "README,"))]
            summary.append(
                "Release files (test pins, README/DESIGN, CHANGELOG, patch version) "
                "are resealed in the same commit."
            )
        _write_outputs(
            args, document, review_id, render_record(approval, passkey, document, summary), approval
        )
        if args.reseal:
            try:
                _reseal_review_release(
                    previous_text, args.manifest, document, approval, plain_summary
                )
            except Exception as exc:  # noqa: BLE001 - the PR still records the decision
                note = (
                    "\n> **Not re-pinned automatically:** "
                    f"{type(exc).__name__}: {exc}. Update `tests/test_manifest.py`, the "
                    "version and the changelog by hand before merging.\n"
                )
                record_path = args.record_dir / f"{review_id}.md"
                record_path.write_text(
                    record_path.read_text(encoding="utf-8") + note, encoding="utf-8"
                )
                print(f"::warning::automatic re-pin failed: {exc}", file=sys.stderr)
        print("\n".join(summary))
    except (ReviewError, OSError, ValueError, KeyError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
