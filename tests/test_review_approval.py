"""Passkey-signed web reviews (`scripts/review_approval.py`, `review-site/`)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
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


# ---------------------------------------------------------------------------
# Permission changes to already-reviewed tools


def _permission(changes: dict[str, Any], base: str | None = None) -> dict[str, Any]:
    return {
        "kind": "permission_change",
        "change_id": "fedcba9876543210",
        "base_manifest_digest": base or load_manifest_text(MANIFEST.read_text()).digest,
        "changes": changes,
    }


def _open_read() -> str:
    """A read that is open in the shipped manifest (the web console moves these)."""
    return next(
        e.provider_tool_name
        for e in load_manifest_text(MANIFEST.read_text()).entries
        if e.read_allowed and not e.mutates
    )


def _closed_read() -> str:
    """A denied, non-trading, read-shaped tool that a signed change may open."""
    document = json.loads(MANIFEST.read_text())
    for entry in document["entries"]:
        if entry["disposition"] != "denied" or entry.get("mutates"):
            continue
        name = entry["capability"]
        if name.startswith(("get_", "list_", "search")) and "order" not in name:
            return name
    raise AssertionError("no closed read-shaped tool left in the manifest")


def _registry(passkey: OpensslPasskey) -> PasskeyRegistry:
    return PasskeyRegistry(RP_ID, ORIGIN, (review_approval.Passkey(
        passkey.entry["credential_id"], passkey.entry["name"],
        base64.b64decode(passkey.entry["public_key_spki"]),
    ),))  # fmt: skip


def test_a_signed_permission_change_closes_and_opens_tools(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    close, open_ = _open_read(), _closed_read()
    signed = _permission(
        {
            close: {
                "disposition": "denied",
                "rationale": "No consumer reads this from here any more.",
            },
            open_: {
                "disposition": "allowed",
                "rationale": "Research reads this from now on.",
            },
        }
    )
    document, who = review_approval.apply_permission_approval(
        _approval(signed, passkey.assert_(signed)), MANIFEST, _registry(passkey)
    )
    assert who.name == "Owner"
    by = {e["capability"]: e for e in document["entries"]}
    assert by[close]["disposition"] == "denied"
    assert by[open_]["disposition"] == "allowed"
    assert "Denied on web review" in by[close]["rationale"]
    before = load_manifest_text(MANIFEST.read_text())
    reloaded = load_manifest_text(json.dumps(document))
    assert reloaded.digest != before.digest
    assert (
        document["provider_surface_digest"]
        == json.loads(MANIFEST.read_text())["provider_surface_digest"]
    )
    untouched = {e.provider_tool_name: e for e in before.entries}
    for e in reloaded.entries:
        assert e.mutates == untouched[e.provider_tool_name].mutates
        assert e.schema_digest == untouched[e.provider_tool_name].schema_digest


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"place_equity_order": {"disposition": "allowed", "rationale": "x" * 30}}, "trading"),
        ({"cancel_crypto_order": {"disposition": "allowed", "rationale": "x" * 30}}, "trading"),
        ({_closed_read(): {"disposition": "allowed", "rationale": "short"}}, "rationale"),
        ({_open_read(): {"disposition": "allowed", "rationale": "x" * 30}}, "already allowed"),
        ({"no_such_tool": {"disposition": "denied", "rationale": "x" * 30}}, "no such"),
        ({"get_accounts": {"disposition": "maybe", "rationale": "x" * 30}}, "disposition"),
        ({}, "names no tools"),
    ],
)
def test_permission_change_rules(tmp_path: Path, changes: dict[str, Any], problem: str) -> None:
    passkey = OpensslPasskey(tmp_path)
    signed = _permission(changes)
    with pytest.raises(ReviewError, match=problem):
        review_approval.apply_permission_approval(
            _approval(signed, passkey.assert_(signed)), MANIFEST, _registry(passkey)
        )


def test_permission_change_and_review_cannot_stand_in_for_each_other(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    stale = _permission(
        {"get_accounts": {"disposition": "denied", "rationale": "x" * 30}},
        base="sha256:" + "0" * 64,
    )
    with pytest.raises(ReviewError, match="different committed manifest"):
        review_approval.apply_permission_approval(
            _approval(stale, passkey.assert_(stale)), MANIFEST, _registry(passkey)
        )
    perm = _permission({"get_accounts": {"disposition": "denied", "rationale": "x" * 30}})
    with pytest.raises(ReviewError, match="not a tool review"):
        apply_approval(
            _candidate(), _approval(perm, passkey.assert_(perm)), MANIFEST, _registry(passkey)
        )
    review = _signed(_candidate())
    with pytest.raises(ReviewError, match="not a permission change"):
        review_approval.apply_permission_approval(
            _approval(review, passkey.assert_(review)), MANIFEST, _registry(passkey)
        )


def test_cli_apply_permissions_writes_manifest_and_record(tmp_path: Path) -> None:
    passkey = OpensslPasskey(tmp_path)
    signed = _permission(
        {_open_read(): {"disposition": "denied", "rationale": "Not used | any more."}}
    )
    (tmp_path / "approval.json").write_text(json.dumps(_approval(signed, passkey.assert_(signed))))
    (tmp_path / "passkeys.json").write_text(
        json.dumps({"rp_id": RP_ID, "origin": ORIGIN, "passkeys": [passkey.entry]})
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(MANIFEST.read_text())
    records = tmp_path / "records"
    code = review_approval.main(
        [
            "apply-permissions",
            "--approval", str(tmp_path / "approval.json"),
            "--manifest", str(manifest),
            "--passkeys", str(tmp_path / "passkeys.json"),
            "--record-dir", str(records),
        ]
    )  # fmt: skip
    assert code == 0
    record = (records / "perm-fedcba9876543210.md").read_text()
    assert f"`{_open_read()}` | denied | Not used \\| any more." in record
    assert (
        load_manifest_text(manifest.read_text()).digest
        != load_manifest_text(MANIFEST.read_text()).digest
    )


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_site_locks_every_tool_python_would_refuse_to_open() -> None:
    """The page's trading lock is only a hint, but it must not offer what apply refuses."""
    from tool_review import CATEGORY_TRADING, classify_tool

    script = (
        "import('" + (ROOT / "review-site/src/lib.js").as_uri() + "').then((m) => {"
        "const names = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "console.log(JSON.stringify(names.filter((n) => m.tradingLocked(n))));})"
    )
    entries = json.loads(MANIFEST.read_text())["entries"]
    names = [e["provider_tool_name"] for e in entries]
    out = subprocess.run(
        ("node", "-e", script), input=json.dumps(names), capture_output=True, text=True, check=True
    )
    locked = set(json.loads(out.stdout))
    for e in entries:
        c = classify_tool(
            e["provider_tool_name"], e["input_schema"], e["annotations"], e["description"]
        )
        if c.category == CATEGORY_TRADING:
            assert e["provider_tool_name"] in locked, e["provider_tool_name"]


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_a_resealed_permission_change_is_a_releasable_commit(tmp_path: Path) -> None:
    """`--reseal` leaves a tree whose manifest tests pass and the release check accepts."""
    if not subprocess.run(
        ["git", "-C", str(ROOT), "describe", "--tags", "--abbrev=0"], capture_output=True
    ).stdout:
        pytest.skip("no release tag in this checkout")
    clone = tmp_path / "repo"
    subprocess.run(["git", "clone", "--quiet", str(ROOT), str(clone)], check=True)
    for rel in ("scripts", "tests", "src"):  # this checkout's working tree, not HEAD
        shutil.rmtree(clone / rel)
        shutil.copytree(ROOT / rel, clone / rel, ignore=shutil.ignore_patterns("__pycache__"))
    git = ["git", "-C", str(clone), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "--quiet", "--allow-empty", "-m", "base"], check=True)
    base = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()

    passkey = OpensslPasskey(tmp_path)
    close, open_ = _open_read(), _closed_read()
    signed = _permission(
        {
            close: {"disposition": "denied", "rationale": "No consumer reads this any more."},
            open_: {"disposition": "allowed", "rationale": "Research reads this from now on."},
        }
    )
    (tmp_path / "approval.json").write_text(json.dumps(_approval(signed, passkey.assert_(signed))))
    (tmp_path / "passkeys.json").write_text(
        json.dumps({"rp_id": RP_ID, "origin": ORIGIN, "passkeys": [passkey.entry]})
    )
    env = {**os.environ, "PYTHONPATH": str(clone / "src")}
    applied = subprocess.run(
        [
            sys.executable, "scripts/review_approval.py", "apply-permissions",
            "--approval", str(tmp_path / "approval.json"),
            "--passkeys", str(tmp_path / "passkeys.json"),
            "--record-dir", "manifest-reviews",
            "--reseal",
        ],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert applied.returncode == 0, applied.stderr
    assert "::warning::" not in applied.stderr, applied.stderr
    record = (clone / "manifest-reviews/perm-fedcba9876543210.md").read_text()
    assert "Not re-pinned" not in record
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "--quiet", "-m", "reseal"], check=True)

    tests = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_manifest.py"],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert tests.returncode == 0, tests.stdout[-3000:]
    verified = subprocess.run(
        [sys.executable, "scripts/verify_release_pr.py", base, "HEAD"],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert verified.returncode == 0, verified.stderr


def test_paired_tools_cannot_be_split(tmp_path: Path) -> None:
    from tool_review import PAIRED_TOOLS

    document = load_manifest_text(MANIFEST.read_text())
    first, second = PAIRED_TOOLS[0]
    state = {e.capability: e.disposition for e in document.entries}
    flip = "denied" if state[first] == "allowed" else "allowed"
    passkey = OpensslPasskey(tmp_path)
    one = _permission({first: {"disposition": flip, "rationale": "x" * 30}})
    with pytest.raises(ReviewError, match="pair"):
        review_approval.apply_permission_approval(
            _approval(one, passkey.assert_(one)), MANIFEST, _registry(passkey)
        )
    both = _permission({n: {"disposition": flip, "rationale": "x" * 30} for n in (first, second)})
    review_approval.apply_permission_approval(
        _approval(both, passkey.assert_(both)), MANIFEST, _registry(passkey)
    )


# ---------------------------------------------------------------------------
# A signed tool review carried into a release-shaped commit (`apply --reseal`)


def _shape_pair() -> tuple[dict[str, Any], dict[str, Any]]:
    previous = json.loads(MANIFEST.read_text())
    return previous, copy.deepcopy(previous)


def _first(document: dict[str, Any], disposition: str) -> dict[str, Any]:
    return next(
        e for e in document["entries"] if e["disposition"] == disposition and not e.get("mutates")
    )


def test_review_shape_rederives_a_kept_allowed_tool_whose_schema_moved() -> None:
    from reseal_pins import check_review_shape

    previous, new = _shape_pair()
    entry = _first(new, "allowed")
    entry["input_schema"] = {
        **(entry.get("input_schema") or {}),
        "description": "moved by the provider",
    }
    opened, closed, rederive, decided = check_review_shape(
        previous, new, {"added": {}, "removed": [], "changed_allowed": {}}
    )
    assert (opened, closed, decided) == (set(), set(), {})
    assert rederive == {entry["capability"]}


def test_review_shape_takes_added_tools_with_their_signed_disposition() -> None:
    from reseal_pins import check_review_shape

    previous, new = _shape_pair()
    template = _first(new, "allowed")
    new["entries"].append({**copy.deepcopy(template), "provider_tool_name": "get_x",
                           "capability": "get_x"})  # fmt: skip
    signed = {"get_x": {"capability": "get_x", "disposition": "allowed", "mutates": False}}
    opened, closed, _, decided = check_review_shape(
        previous, new, {"added": signed, "changed_allowed": {}}
    )
    assert opened == {"get_x"} and closed == set() and decided == {"get_x": "allowed"}

    signed["get_x"]["disposition"] = "denied"
    with pytest.raises(Exception, match="signed disposition"):
        check_review_shape(previous, new, {"added": signed, "changed_allowed": {}})
    with pytest.raises(Exception, match="exactly the added tools"):
        check_review_shape(previous, new, {"added": {}, "changed_allowed": {}})


def test_review_shape_refuses_what_the_signature_did_not_decide() -> None:
    from reseal_pins import check_review_shape

    previous, new = _shape_pair()
    new["entries"].pop()
    with pytest.raises(Exception, match="re-pin by hand"):
        check_review_shape(previous, new, {"added": {}, "changed_allowed": {}})

    previous, new = _shape_pair()
    entry = _first(new, "allowed")
    entry["disposition"] = "denied"
    with pytest.raises(Exception, match="without a signed decision"):
        check_review_shape(previous, new, {"added": {}, "changed_allowed": {}})
    _, closed, _, decided = check_review_shape(
        previous,
        new,
        {"added": {}, "changed_allowed": {entry["provider_tool_name"]: {"action": "deny"}}},
    )
    assert closed == {entry["capability"]} and decided == {entry["capability"]: "denied"}

    previous, new = _shape_pair()
    entry = _first(new, "denied")
    entry["disposition"] = "allowed"
    with pytest.raises(Exception, match="without a signed decision"):
        check_review_shape(previous, new, {"added": {}, "changed_allowed": {}})

    previous, new = _shape_pair()
    _first(new, "allowed")["mutates"] = True
    with pytest.raises(Exception, match="never moves it"):
        check_review_shape(previous, new, {"added": {}, "changed_allowed": {}})


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_a_resealed_web_review_is_a_releasable_commit(tmp_path: Path) -> None:
    """`apply --reseal` leaves a tree whose manifest tests pass and the release check accepts."""
    if not subprocess.run(
        ["git", "-C", str(ROOT), "describe", "--tags", "--abbrev=0"], capture_output=True
    ).stdout:
        pytest.skip("no release tag in this checkout")
    clone = tmp_path / "repo"
    subprocess.run(["git", "clone", "--quiet", str(ROOT), str(clone)], check=True)
    for rel in ("scripts", "tests", "src"):  # this checkout's working tree, not HEAD
        shutil.rmtree(clone / rel)
        shutil.copytree(ROOT / rel, clone / rel, ignore=shutil.ignore_patterns("__pycache__"))
    git = ["git", "-C", str(clone), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "--quiet", "--allow-empty", "-m", "base"], check=True)
    base = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()

    passkey = OpensslPasskey(tmp_path)
    candidate = _candidate()
    # Every allowed entry ships an output schema (pinned by digest).
    candidate["tools"][-2]["output_schema"] = {"type": "object"}
    signed = _signed(candidate)
    (tmp_path / "candidate.json").write_text(json.dumps(candidate))
    (tmp_path / "approval.json").write_text(json.dumps(_approval(signed, passkey.assert_(signed))))
    (tmp_path / "passkeys.json").write_text(
        json.dumps({"rp_id": RP_ID, "origin": ORIGIN, "passkeys": [passkey.entry]})
    )
    env = {**os.environ, "PYTHONPATH": str(clone / "src")}
    applied = subprocess.run(
        [
            sys.executable, "scripts/review_approval.py", "apply",
            "--candidate", str(tmp_path / "candidate.json"),
            "--approval", str(tmp_path / "approval.json"),
            "--passkeys", str(tmp_path / "passkeys.json"),
            "--record-dir", "manifest-reviews",
            "--reseal",
        ],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert applied.returncode == 0, applied.stderr
    assert "::warning::" not in applied.stderr, applied.stderr
    record = (clone / "manifest-reviews/0123456789abcdef.md").read_text()
    assert "Not re-pinned" not in record
    changelog = (clone / "CHANGELOG.md").read_text()
    assert "passkey-signed tool review" in changelog and "get_bond_quotes" in changelog
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "--quiet", "-m", "reseal"], check=True)

    tests = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_manifest.py"],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert tests.returncode == 0, tests.stdout[-3000:]
    verified = subprocess.run(
        [sys.executable, "scripts/verify_release_pr.py", base, "HEAD"],
        cwd=clone, env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert verified.returncode == 0, verified.stderr
