"""Passkey-signed web reviews (`scripts/review_approval.py`, `review-site/`)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import review_approval  # noqa: E402
from review_approval import (  # noqa: E402
    PasskeyRegistry,
    apply_approval,
    b64url_encode,
    canonical_json,
    load_registry,
    verify_approval,
)
from tool_review import ReviewError, build_bundle, diff_surface  # noqa: E402

from rh_mcp.manifest import load_manifest_text  # noqa: E402
from tests.test_manifest_automation import candidate_from_active  # noqa: E402

MANIFEST = ROOT / "src/rh_mcp/manifests/read-manifest.json"
RP_ID = "trading.llmat.dev"
ORIGIN = "https://trading.llmat.dev"


def _candidate() -> dict[str, Any]:
    candidate = candidate_from_active()
    candidate["tools"].append(
        {
            "provider_tool_name": "get_bond_quotes",
            "description": "Bond quotes — 债券报价",
            "input_schema": {
                "type": "object",
                "properties": {"symbols": {"type": "array", "items": {"type": "string"}}},
                "additionalProperties": False,
            },
            "output_schema": None,
            "annotations": {"readOnlyHint": True},
        }
    )
    candidate["tools"].append(
        {
            "provider_tool_name": "place_bond_order",
            "description": "Place a bond order.",
            "input_schema": {"type": "object", "properties": {"quantity": {"type": "number"}}},
            "output_schema": None,
            "annotations": {},
        }
    )
    return candidate


def _signed(candidate: dict[str, Any], *, allow_order: bool = False) -> dict[str, Any]:
    diff = diff_surface(candidate, MANIFEST)
    return {
        "review_id": "0123456789abcdef",
        "candidate_sha256": diff.candidate_sha256,
        "base_manifest_digest": diff.manifest_digest,
        "decisions": {
            "added": {
                "get_bond_quotes": {
                    "capability": "get_bond_quotes",
                    "disposition": "allowed",
                    "mutates": False,
                    "rationale": "Reviewed on the web: plain bond quote read.",
                },
                "place_bond_order": {
                    "capability": "place_bond_order",
                    "disposition": "allowed" if allow_order else "denied",
                    "mutates": True,
                    "rationale": "Order placement; never on this gateway.",
                },
            },
            "removed": [],
            "changed_allowed": {},
        },
    }


class OpensslPasskey:
    """A P-256 key used exactly like a platform authenticator would."""

    def __init__(self, tmp: Path, name: str = "Owner") -> None:
        self.key = tmp / f"{name}.pem"
        subprocess.run(
            (
                "openssl",
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(self.key),
            ),
            check=True,
            capture_output=True,
        )
        spki = subprocess.run(
            ("openssl", "ec", "-in", str(self.key), "-pubout", "-outform", "DER"),
            check=True,
            capture_output=True,
        ).stdout
        self.entry = {
            "credential_id": b64url_encode(hashlib.sha256(spki).digest()[:16]),
            "name": name,
            "public_key_spki": base64.b64encode(spki).decode(),
        }
        self.tmp = tmp

    def assert_(
        self,
        signed: dict[str, Any],
        *,
        origin: str = ORIGIN,
        rp_id: str = RP_ID,
        flags: int = 0x05,
    ) -> dict[str, str]:
        challenge = b64url_encode(hashlib.sha256(canonical_json(signed)).digest())
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": challenge, "origin": origin}
        ).encode()
        auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + b"\0\0\0\1"
        message = self.tmp / "message.bin"
        message.write_bytes(auth_data + hashlib.sha256(client_data).digest())
        signature = subprocess.run(
            ("openssl", "dgst", "-sha256", "-sign", str(self.key), str(message)),
            check=True,
            capture_output=True,
        ).stdout
        return {
            "credential_id": self.entry["credential_id"],
            "authenticator_data": b64url_encode(auth_data),
            "client_data_json": b64url_encode(client_data),
            "signature": b64url_encode(signature),
        }


def _registry(*passkeys: OpensslPasskey) -> PasskeyRegistry:
    return review_approval.PasskeyRegistry(
        RP_ID,
        ORIGIN,
        tuple(
            review_approval.Passkey(
                p.entry["credential_id"],
                p.entry["name"],
                base64.b64decode(p.entry["public_key_spki"]),
            )
            for p in passkeys
        ),
    )


def _approval(signed: dict[str, Any], assertion: dict[str, str]) -> dict[str, Any]:
    return {"format": "rh-mcp-review-approval/1", "signed": signed, "assertion": assertion}


def test_a_signed_review_writes_a_loadable_manifest(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    candidate = _candidate()
    signed = _signed(candidate)
    document, who = apply_approval(
        candidate, _approval(signed, passkey.assert_(signed)), MANIFEST, _registry(passkey)
    )
    assert who.name == "Owner"
    assert document["reviewer"]["name"] == "Owner"
    entries = {e.provider_tool_name: e for e in load_manifest_text(json.dumps(document)).entries}
    assert entries["get_bond_quotes"].disposition == "allowed"
    assert entries["place_bond_order"].disposition == "denied"


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"origin": "https://evil.example"}, "different origin"),
        ({"rp_id": "evil.example"}, "relying party"),
        ({"flags": 0x01}, "verification"),
    ],
)
def test_assertions_for_the_wrong_context_are_refused(
    tmp_path: Path, kwargs: dict[str, Any], match: str
) -> None:
    passkey = OpensslPasskey(tmp_path)
    signed = _signed(_candidate())
    with pytest.raises(ReviewError, match=match):
        verify_approval(_approval(signed, passkey.assert_(signed, **kwargs)), _registry(passkey))


def test_changed_decisions_do_not_verify(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    signed = _signed(_candidate())
    assertion = passkey.assert_(signed)
    forged = copy.deepcopy(signed)
    forged["decisions"]["added"]["get_bond_quotes"]["disposition"] = "denied"
    with pytest.raises(ReviewError, match="does not cover"):
        verify_approval(_approval(forged, assertion), _registry(passkey))


def test_an_unregistered_passkey_is_refused(tmp_path: Path) -> None:
    owner, stranger = OpensslPasskey(tmp_path, "Owner"), OpensslPasskey(tmp_path, "Stranger")
    signed = _signed(_candidate())
    with pytest.raises(ReviewError, match="not registered"):
        verify_approval(_approval(signed, stranger.assert_(signed)), _registry(owner))


def test_a_signature_over_the_raw_bytes_but_by_another_key_fails(tmp_path: Path) -> None:
    owner, stranger = OpensslPasskey(tmp_path, "Owner"), OpensslPasskey(tmp_path, "Stranger")
    signed = _signed(_candidate())
    assertion = stranger.assert_(signed)
    assertion["credential_id"] = owner.entry["credential_id"]
    with pytest.raises(ReviewError, match="does not verify"):
        verify_approval(_approval(signed, assertion), _registry(owner))


def test_even_a_valid_signature_cannot_allow_an_order_tool(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    candidate = _candidate()
    signed = _signed(candidate, allow_order=True)
    with pytest.raises(ReviewError, match="trading-shaped"):
        apply_approval(
            candidate, _approval(signed, passkey.assert_(signed)), MANIFEST, _registry(passkey)
        )


def test_an_approval_for_another_observation_is_refused(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    candidate = _candidate()
    signed = _signed(candidate)
    other = copy.deepcopy(candidate)
    other["tools"][-2]["description"] = "changed after signing"
    with pytest.raises(ReviewError, match="different observation"):
        apply_approval(
            other, _approval(signed, passkey.assert_(signed)), MANIFEST, _registry(passkey)
        )


def test_the_committed_registry_is_bound_to_the_site_and_holds_p256_keys() -> None:
    registry = load_registry()
    assert registry.rp_id == RP_ID
    assert registry.origin == ORIGIN
    assert registry.passkeys
    for passkey in registry.passkeys:
        key = subprocess.run(
            ("openssl", "pkey", "-pubin", "-inform", "DER", "-noout", "-text"),
            input=passkey.public_key_spki,
            capture_output=True,
            check=True,
        ).stdout
        assert b"P-256" in key or b"prime256v1" in key
        assert "@" not in passkey.name, "the registry is public: no email addresses"


def test_an_empty_registry_refuses_everything(tmp_path: Path) -> None:
    path = tmp_path / "passkeys.json"
    path.write_text(json.dumps({"rp_id": RP_ID, "origin": ORIGIN, "passkeys": []}))
    with pytest.raises(ReviewError, match="no reviewer passkey"):
        load_registry(path)


def test_cli_apply_writes_manifest_and_audit_record(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    candidate = _candidate()
    signed = _signed(candidate)
    (tmp_path / "candidate.json").write_text(json.dumps(candidate))
    (tmp_path / "approval.json").write_text(json.dumps(_approval(signed, passkey.assert_(signed))))
    (tmp_path / "passkeys.json").write_text(
        json.dumps({"rp_id": RP_ID, "origin": ORIGIN, "passkeys": [passkey.entry]})
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(MANIFEST.read_text())
    records = tmp_path / "records"
    code = review_approval.main(
        [
            "apply",
            "--candidate", str(tmp_path / "candidate.json"),
            "--approval", str(tmp_path / "approval.json"),
            "--manifest", str(manifest),
            "--passkeys", str(tmp_path / "passkeys.json"),
            "--record-dir", str(records),
        ]
    )  # fmt: skip
    assert code == 0
    assert "get_bond_quotes" in manifest.read_text()
    record = (records / "0123456789abcdef.md").read_text()
    assert "Owner" in record and "place_bond_order" in record
    assert review_approval.main(
        [
            "verify",
            "--approval", str(records / "0123456789abcdef.approval.json"),
            "--passkeys", str(tmp_path / "passkeys.json"),
        ]
    ) == 0  # fmt: skip


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_browser_signer_and_the_python_verifier_agree(tmp_path: Path) -> None:
    """Same bytes on both sides: the JS canonical form over a real candidate."""
    candidate = _candidate()
    signed = _signed(candidate)
    payload = tmp_path / "signed.json"
    payload.write_text(json.dumps(signed, ensure_ascii=False), encoding="utf-8")
    out = subprocess.run(
        ("node", str(ROOT / "review-site/test/sign-cli.mjs"), str(payload)),
        check=True,
        capture_output=True,
    )
    produced = json.loads(out.stdout)
    passkeys = tmp_path / "passkeys.json"
    passkeys.write_text(json.dumps(produced["passkeys"]))
    document, who = apply_approval(
        candidate, produced["approval"], MANIFEST, load_registry(passkeys)
    )
    assert who.name == "Web Reviewer"
    assert any(e["provider_tool_name"] == "get_bond_quotes" for e in document["entries"])


def test_the_bundle_carries_what_the_page_needs() -> None:
    candidate = _candidate()
    bundle = build_bundle(diff_surface(candidate, MANIFEST), candidate)
    by_name = {tool["name"]: tool for tool in bundle["added"]}
    assert by_name["place_bond_order"]["category"] == "trading"
    assert by_name["get_bond_quotes"]["category"] == "read"
    assert bundle["worksheet"]["candidate_sha256"] == bundle["candidate_sha256"]
    json.dumps(bundle)  # must be JSON-serialisable for the upload
