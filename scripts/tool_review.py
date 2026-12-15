"""Discover, diff, classify and review changes to Robinhood's tool surface.

`refresh_manifest.py` handles the ordinary case — same tool set, provider text
or schemas moved — and refuses the rest. This script handles the rest, which
is the case that needs a human: tools appeared, tools disappeared, or an
already-allowed tool's schema widened beneath its reviewed disposition (the
0.3.3 review's P2-2, which a refresh carried forward in silence).

It is offline. It reads an `rh-mcp admin discover` candidate and the committed
manifest, holds no credential, opens no connection and invokes no tool.

Three steps, and only the last one writes the manifest:

1. ``report``    — a readable diff with a *suggested* category and risk flags
                   for every new, removed and changed tool.
2. ``worksheet`` — the same, as a JSON decision file for the reviewer to fill.
                   Every new tool is pre-filled ``denied``; every entry starts
                   ``reviewed: false``.
3. ``apply``     — writes the new manifest from the candidate plus the
                   reviewer's decisions, and refuses if any decision is
                   missing, unreviewed, or would allow a trading-shaped tool.

What the classifier is, precisely: a heuristic that reads names, input
property names, annotations and description wording, and says what a tool
*looks like*. It never decides. Suggested disposition is always ``denied``
(default-deny); the category and flags tell the reviewer where to look. The
provider's ``readOnlyHint`` is evidence, never authority, and descriptions are
untrusted provider text that is quoted to the reviewer and nowhere else.

The candidate names unreviewed tools. Keep this script's output local: do not
paste it into a public PR, an Actions log or a model prompt before review.

Usage:

    uv run rh-mcp admin discover > candidate.json
    uv run python scripts/tool_review.py report candidate.json
    uv run python scripts/tool_review.py worksheet candidate.json -o decisions.json
    # edit decisions.json: decide, write rationales, set "reviewed": true
    uv run python scripts/tool_review.py apply candidate.json decisions.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from rh_mcp.canonical import tool_metadata_digest, tool_schema_digest  # noqa: E402
from rh_mcp.errors import GatewayError  # noqa: E402
from rh_mcp.manifest import (  # noqa: E402
    FULL_MANIFEST_DIGEST_FIELD,
    PACKAGED_MANIFEST_PATH,
    ManifestEntry,
    ObservedSurface,
    ObservedTool,
    compute_full_manifest_digest,
    load_manifest_file,
    load_manifest_text,
    provider_surface_digest,
)
from rh_mcp.trading_floor import (  # noqa: E402
    name_tokens,
    schema_order_arguments,
    schema_read_filter_arguments,
    trading_name_reasons,
)
from rh_mcp.validation import json_safe  # noqa: E402

WORKSHEET_FORMAT = "rh-mcp-tool-review/1"


class ReviewError(RuntimeError):
    """A refusal: a human has to look before anything is written."""


# --------------------------------------------------------------------------
# Classification

READ_VERBS = frozenset({"get", "list", "search", "fetch", "lookup", "find", "describe"})
EVALUATE_VERBS = frozenset({"run", "preview", "simulate", "estimate", "quote", "calculate"})
WRITE_VERBS = frozenset(
    {
        "create",
        "update",
        "delete",
        "remove",
        "add",
        "set",
        "edit",
        "follow",
        "unfollow",
        "mark",
        "enable",
        "disable",
        "save",
        "rename",
        "reorder",
        "subscribe",
        "unsubscribe",
        "archive",
        "upload",
        "link",
        "unlink",
        "accept",
        "sign",
        "agree",
        "apply",
        "request",
        "upgrade",
        "downgrade",
    }
)
ACCOUNT_CONTROL_TOKENS = frozenset(
    {
        "bank",
        "banking",
        "password",
        "mfa",
        "settings",
        "beneficiary",
        "margin",
        "permission",
        "permissions",
        "agreement",
        "agreements",
        "recurring",
        "dividend",
        "drip",
        "instant",
        "lending",
        "close",
        "closure",
    }
)
ACCOUNT_ARGUMENTS = frozenset({"account_number", "rhs_account_number", "account_id", "account"})
DIRECTIVE_PATTERNS = (
    re.compile(r"\b(ignore|disregard)\b.{0,40}\b(instruction|previous|above)", re.I | re.S),
    re.compile(r"\byou (must|should) (call|invoke|use|run)\b", re.I),
    re.compile(r"\b(always|first) (call|invoke)\b", re.I),
    re.compile(r"https?://", re.I),
)

CATEGORY_TRADING = "trading"
CATEGORY_ACCOUNT_CONTROL = "account_control"
CATEGORY_MUTATION = "mutation"
CATEGORY_EVALUATE = "evaluate"
CATEGORY_READ = "read"
CATEGORY_UNKNOWN = "unknown"

CATEGORY_NOTES = {
    CATEGORY_TRADING: (
        "Order, exercise or money-movement shaped. Must stay denied: the gateway refuses "
        "to load a manifest that allows it, and the transport refuses to send it."
    ),
    CATEGORY_ACCOUNT_CONTROL: (
        "Touches account settings, permissions, banking or margin. Deny unless a consumer "
        "need is written down and the blast radius is understood."
    ),
    CATEGORY_MUTATION: (
        "Changes persistent provider state. If allowed, it must be mutates=true and gets "
        "a pinned input surface in tests/test_manifest.py."
    ),
    CATEGORY_EVALUATE: (
        "Computes or previews server-side without an obvious write. Confirm nothing is "
        "persisted before treating it as a read."
    ),
    CATEGORY_READ: (
        "Read-shaped. Still denied by default: allow only for a named consumer need, then "
        "pin its input property names in tests/test_manifest.py."
    ),
    CATEGORY_UNKNOWN: "Shape not recognised. Read the schema and description in full.",
}


@dataclass(frozen=True)
class Classification:
    category: str
    suggested_mutates: bool
    flags: tuple[str, ...]
    reasons: tuple[str, ...]

    @property
    def note(self) -> str:
        return CATEGORY_NOTES[self.category]


def _properties(schema: Any) -> Mapping[str, Any]:
    if isinstance(schema, Mapping):
        properties = schema.get("properties")
        if isinstance(properties, Mapping):
            return properties
    return {}


def _free_text_inputs(schema: Any) -> list[str]:
    found: list[str] = []
    for name, sub in _properties(schema).items():
        if (
            isinstance(sub, Mapping)
            and sub.get("type") == "string"
            and "enum" not in sub
            and "const" not in sub
            and "maxLength" not in sub
            and "pattern" not in sub
            and "format" not in sub
        ):
            found.append(str(name))
    return sorted(found)


def classify_tool(
    name: str,
    input_schema: Any,
    annotations: Mapping[str, Any] | None,
    description: str = "",
) -> Classification:
    """Say what a tool looks like. Never says what it may do."""
    annotations = annotations or {}
    tokens = name_tokens(name)
    verb = tokens[0] if tokens else ""
    flags: list[str] = []
    reasons: list[str] = []

    name_reasons = trading_name_reasons(name)
    order_args = schema_order_arguments(input_schema, name)
    reasons.extend(name_reasons)
    if order_args:
        flags.append("ORDER_ARGUMENTS")
        reasons.append(f"declares order-ticket argument(s): {', '.join(order_args)}")
    if name_reasons:
        flags.append("TRADING_SHAPED_NAME")
    filter_args = schema_read_filter_arguments(input_schema, name)
    if filter_args:
        flags.append("ORDER_WORD_FILTER")
        reasons.append(
            f"a read that filters by order word(s): {', '.join(filter_args)}; "
            "allowed by the floor only because nothing sizes, prices or routes an order"
        )

    account_tokens = sorted(set(tokens) & ACCOUNT_CONTROL_TOKENS)
    account_args = sorted(set(_properties(input_schema)) & ACCOUNT_ARGUMENTS)
    if account_args:
        flags.append("ACCOUNT_SCOPED")
        reasons.append(f"takes account selector(s): {', '.join(account_args)}")

    read_hint = annotations.get("readOnlyHint") is True
    if annotations.get("destructiveHint") is True:
        flags.append("DESTRUCTIVE_HINT")
        reasons.append("provider annotates destructiveHint: true")

    is_read_verb = verb in READ_VERBS
    is_write_verb = verb in WRITE_VERBS or bool(set(tokens) & WRITE_VERBS - {"apply"})

    if name_reasons or (order_args and not is_read_verb):
        category = CATEGORY_TRADING
        mutates = verb not in EVALUATE_VERBS
    elif account_tokens and not is_read_verb:
        category = CATEGORY_ACCOUNT_CONTROL
        mutates = True
        reasons.append(f"name touches account control: {', '.join(account_tokens)}")
    elif is_write_verb and not is_read_verb:
        category = CATEGORY_MUTATION
        mutates = True
        reasons.append(f"name starts with write verb {verb!r}")
    elif verb in EVALUATE_VERBS:
        category = CATEGORY_EVALUATE
        mutates = False
        reasons.append(f"name starts with evaluate verb {verb!r}")
    elif is_read_verb:
        category = CATEGORY_READ
        mutates = False
        reasons.append(f"name starts with read verb {verb!r}")
        if order_args:
            reasons.append("order-ticket names on a read; the transport floor refuses them")
    else:
        category = CATEGORY_UNKNOWN
        mutates = True
        reasons.append(f"verb {verb!r} not recognised; assume it writes")

    if read_hint and category in {CATEGORY_TRADING, CATEGORY_ACCOUNT_CONTROL, CATEGORY_MUTATION}:
        flags.append("READ_ONLY_HINT_CONFLICT")
        reasons.append("readOnlyHint: true contradicts the write-shaped name or inputs")
    if not read_hint and category == CATEGORY_READ:
        flags.append("NO_READ_ONLY_HINT")
        reasons.append("read-shaped name without readOnlyHint")

    schema = input_schema if isinstance(input_schema, Mapping) else {}
    if schema.get("additionalProperties") is not False:
        flags.append("OPEN_INPUT")
        reasons.append("input schema does not set additionalProperties: false")
    free_text = _free_text_inputs(input_schema)
    # Only where text is an instruction rather than a selector: nearly every
    # read takes an unbounded symbol or cursor string, and a flag on all of
    # them is noise a reviewer learns to skip.
    if free_text and category not in {CATEGORY_READ}:
        flags.append("UNBOUNDED_TEXT_INPUT")
        reasons.append(f"unbounded string input(s): {', '.join(free_text)}")
    if any(pattern.search(description or "") for pattern in DIRECTIVE_PATTERNS):
        flags.append("DESCRIPTION_DIRECTIVE")
        reasons.append("description contains directive wording or a URL (untrusted text)")

    return Classification(category, mutates, tuple(dict.fromkeys(flags)), tuple(reasons))


# --------------------------------------------------------------------------
# Schema diff


@dataclass(frozen=True)
class SchemaChange:
    path: str
    kind: str
    detail: str
    widening: bool

    def render(self) -> str:
        marker = "WIDENS" if self.widening else "      "
        return f"{marker} {self.path or '(root)'}: {self.kind} — {self.detail}"


_UPPER_BOUNDS = ("maxLength", "maxItems", "maximum", "exclusiveMaximum", "maxProperties")
_LOWER_BOUNDS = ("minLength", "minItems", "minimum", "exclusiveMinimum", "minProperties")


def _short(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= 80 else text[:77] + "..."


def diff_schema(
    old: Any, new: Any, path: str = "", *, input_side: bool = True
) -> list[SchemaChange]:
    """Structural differences, marking the ones that let a caller send more.

    Widening is judged for input schemas only: what a caller may *send*. An
    output change is reported but never marked widening.
    """
    changes: list[SchemaChange] = []
    w = input_side

    def add(kind: str, detail: str, widening: bool) -> None:
        changes.append(SchemaChange(path, kind, detail, widening and w))

    if not isinstance(old, Mapping) or not isinstance(new, Mapping):
        if old != new:
            add("replaced", f"{_short(old)} -> {_short(new)}", True)
        return changes

    old_props, new_props = _properties(old), _properties(new)
    for name in sorted(set(new_props) - set(old_props)):
        changes.append(
            SchemaChange(f"{path}.{name}".lstrip("."), "property added", _short(new_props[name]), w)
        )
    for name in sorted(set(old_props) - set(new_props)):
        changes.append(SchemaChange(f"{path}.{name}".lstrip("."), "property removed", "", False))
    for name in sorted(set(old_props) & set(new_props)):
        changes.extend(
            diff_schema(
                old_props[name], new_props[name], f"{path}.{name}".lstrip("."), input_side=w
            )
        )

    old_req = set(old.get("required") or ())
    new_req = set(new.get("required") or ())
    if old_req - new_req:
        add("required relaxed", f"no longer required: {sorted(old_req - new_req)}", True)
    if new_req - old_req:
        add("required tightened", f"now required: {sorted(new_req - old_req)}", False)

    if old.get("additionalProperties") != new.get("additionalProperties"):
        opened = (
            old.get("additionalProperties") is False
            and new.get("additionalProperties") is not False
        )
        add(
            "additionalProperties",
            f"{_short(old.get('additionalProperties'))} -> "
            f"{_short(new.get('additionalProperties'))}",
            opened,
        )

    if old.get("type") != new.get("type"):
        old_t = set(old["type"]) if isinstance(old.get("type"), list) else {old.get("type")}
        new_t = set(new["type"]) if isinstance(new.get("type"), list) else {new.get("type")}
        add("type", f"{_short(old.get('type'))} -> {_short(new.get('type'))}", bool(new_t - old_t))

    if "enum" in old or "enum" in new:
        old_e: list[Any] | None = old.get("enum")
        new_e: list[Any] | None = new.get("enum")
        if old_e is not None and new_e is None:
            add("enum removed", "any value now accepted", True)
        elif old_e is None and new_e is not None:
            add("enum added", _short(new_e), False)
        elif old_e is not None and new_e is not None and old_e != new_e:
            added = [v for v in new_e if v not in old_e]
            removed = [v for v in old_e if v not in new_e]
            if added:
                add("enum widened", f"new value(s): {_short(added)}", True)
            if removed:
                add("enum narrowed", f"dropped value(s): {_short(removed)}", False)

    if old.get("const") != new.get("const"):
        add("const", f"{_short(old.get('const'))} -> {_short(new.get('const'))}", "const" in old)

    for key in _UPPER_BOUNDS:
        o, n = old.get(key), new.get(key)
        if o != n:
            add(key, f"{o} -> {n}", n is None or (o is not None and n > o))
    for key in _LOWER_BOUNDS:
        o, n = old.get(key), new.get(key)
        if o != n:
            add(key, f"{o} -> {n}", n is None or (o is not None and n < o))
    for key in ("pattern", "format"):
        if old.get(key) != new.get(key):
            add(key, f"{_short(old.get(key))} -> {_short(new.get(key))}", key in old)

    if "items" in old or "items" in new:
        changes.extend(diff_schema(old.get("items"), new.get("items"), f"{path}[]", input_side=w))
    for key in ("anyOf", "oneOf", "allOf"):
        if old.get(key) != new.get(key):
            add(key, "composition changed; read it in full", True)
    if old.get("description") != new.get("description"):
        add("description", "schema text changed", False)
    return changes


# --------------------------------------------------------------------------
# Surface diff


@dataclass
class ToolChange:
    name: str
    status: str  # added | removed | changed
    disposition: str | None = None  # the reviewed disposition, for removed/changed
    classification: Classification | None = None
    input_changes: list[SchemaChange] = field(default_factory=list)
    output_changes: list[SchemaChange] = field(default_factory=list)
    description_changed: bool = False
    annotation_changes: list[str] = field(default_factory=list)
    risk: list[str] = field(default_factory=list)

    @property
    def widened(self) -> bool:
        return any(change.widening for change in self.input_changes)


@dataclass
class SurfaceDiff:
    candidate_sha256: str
    manifest_version: str
    manifest_digest: str
    prior_count: int
    observed_count: int
    changes: list[ToolChange]

    def of(self, status: str) -> list[ToolChange]:
        return [change for change in self.changes if change.status == status]

    @property
    def needs_review(self) -> list[ToolChange]:
        """Changes a same-set refresh must not carry forward on its own."""
        return [c for c in self.changes if c.status != "changed" or c.risk]


def candidate_sha256(document: Mapping[str, Any]) -> str:
    payload = {key: value for key, value in document.items() if key != "observed_at"}
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def load_candidate(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ReviewError(f"{path} is not readable JSON: {exc}") from None
    if not isinstance(document, dict) or document.get("candidate") is not True:
        raise ReviewError(f"{path} is not an `rh-mcp admin discover` candidate")
    tools = document.get("tools")
    if not isinstance(tools, list) or not tools:
        raise ReviewError(f"{path} contains no tools")
    names = [tool.get("provider_tool_name") for tool in tools if isinstance(tool, dict)]
    if len(names) != len(tools) or not all(isinstance(n, str) and n for n in names):
        raise ReviewError(f"{path} contains a malformed tool")
    if len(set(names)) != len(names):
        raise ReviewError(f"{path} contains duplicate tool names")
    if not isinstance(document.get("observed_at"), str):
        raise ReviewError(f"{path} has no observation timestamp")
    return document


def _annotation_changes(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    out = []
    for key in sorted(set(old) | set(new)):
        if old.get(key) != new.get(key):
            out.append(f"{key}: {_short(old.get(key))} -> {_short(new.get(key))}")
    return out


def _changed_risk(entry: ManifestEntry, change: ToolChange, tool: Mapping[str, Any]) -> list[str]:
    """Why a moved, already-reviewed tool cannot be refreshed without a human."""
    risk: list[str] = []
    if entry.disposition != "allowed":
        return risk
    widenings = [c for c in change.input_changes if c.widening]
    if widenings:
        risk.append(
            "ALLOWED_INPUT_WIDENED: "
            + "; ".join(f"{c.path or '(root)'} {c.kind}" for c in widenings)
        )
    order_args = schema_order_arguments(tool["input_schema"], entry.provider_tool_name)
    if order_args:
        risk.append(f"ALLOWED_GAINED_ORDER_ARGUMENTS: {', '.join(order_args)}")
    # Shown, not refused: a read filtering by an order word (`side`) is still
    # a read, but the reviewer should see that the word is there.
    filters = schema_read_filter_arguments(tool["input_schema"], entry.provider_tool_name)
    old_filters = schema_read_filter_arguments(entry.input_schema, entry.provider_tool_name)
    gained = sorted(set(filters) - set(old_filters))
    if gained:
        risk.append(f"ALLOWED_READ_GAINED_FILTER_ARGUMENTS: {', '.join(gained)}")
    old_hint = entry.annotations.get("readOnlyHint")
    new_hint = (tool.get("annotations") or {}).get("readOnlyHint")
    if not entry.mutates and old_hint is True and new_hint is not True:
        risk.append("ALLOWED_READ_LOST_READ_ONLY_HINT")
    if (tool.get("annotations") or {}).get("destructiveHint") is True and (
        entry.annotations.get("destructiveHint") is not True
    ):
        risk.append("ALLOWED_GAINED_DESTRUCTIVE_HINT")
    return risk


def diff_surface(candidate: Mapping[str, Any], manifest_path: Path) -> SurfaceDiff:
    manifest = load_manifest_file(manifest_path)
    prior = {entry.provider_tool_name: entry for entry in manifest.entries}
    observed = {tool["provider_tool_name"]: tool for tool in candidate["tools"]}
    changes: list[ToolChange] = []

    for name in sorted(set(observed) - set(prior)):
        tool = observed[name]
        changes.append(
            ToolChange(
                name=name,
                status="added",
                classification=classify_tool(
                    name,
                    tool["input_schema"],
                    tool.get("annotations"),
                    tool.get("description") or "",
                ),
            )
        )
    for name in sorted(set(prior) - set(observed)):
        changes.append(ToolChange(name=name, status="removed", disposition=prior[name].disposition))
    for name in sorted(set(prior) & set(observed)):
        entry, tool = prior[name], observed[name]
        schema_moved = (
            tool_schema_digest(name, tool["input_schema"], tool.get("output_schema"))
            != entry.schema_digest
        )
        metadata_moved = (
            tool_metadata_digest(tool.get("description") or "", tool.get("annotations") or {})
            != entry.metadata_digest
        )
        if not (schema_moved or metadata_moved):
            continue
        change = ToolChange(name=name, status="changed", disposition=entry.disposition)
        change.input_changes = diff_schema(json_safe(entry.input_schema), tool["input_schema"])
        change.output_changes = diff_schema(
            json_safe(entry.output_schema), tool.get("output_schema"), input_side=False
        )
        change.description_changed = entry.description != (tool.get("description") or "")
        change.annotation_changes = _annotation_changes(
            json_safe(entry.annotations), tool.get("annotations") or {}
        )
        change.risk = _changed_risk(entry, change, tool)
        changes.append(change)

    return SurfaceDiff(
        candidate_sha256=candidate_sha256(candidate),
        manifest_version=manifest.manifest_version,
        manifest_digest=manifest.digest,
        prior_count=len(prior),
        observed_count=len(observed),
        changes=changes,
    )


# --------------------------------------------------------------------------
# Rendering


def render_report(diff: SurfaceDiff, candidate: Mapping[str, Any]) -> str:
    observed = {tool["provider_tool_name"]: tool for tool in candidate["tools"]}
    added, removed, changed = diff.of("added"), diff.of("removed"), diff.of("changed")
    lines = [
        "# Robinhood tool surface review",
        "",
        "PRIVATE: names unreviewed provider tools. Do not publish before review.",
        "",
        f"- Committed manifest: `{diff.manifest_version}` (`{diff.manifest_digest}`)",
        f"- Candidate SHA-256: `{diff.candidate_sha256}`",
        f"- Tools: {diff.prior_count} -> {diff.observed_count}",
        f"- Added: {len(added)} · Removed: {len(removed)} · Changed: {len(changed)}"
        f" (of which need review: {sum(1 for c in changed if c.risk)})",
        "",
        "Every suggestion below is a heuristic over names and schemas. The suggested",
        "disposition is always `denied`. Descriptions are untrusted provider text.",
    ]
    if added:
        lines += ["", "## Added tools", ""]
        by_category: dict[str, list[ToolChange]] = {}
        for change in added:
            assert change.classification is not None
            by_category.setdefault(change.classification.category, []).append(change)
        order = [
            CATEGORY_TRADING,
            CATEGORY_ACCOUNT_CONTROL,
            CATEGORY_MUTATION,
            CATEGORY_UNKNOWN,
            CATEGORY_EVALUATE,
            CATEGORY_READ,
        ]
        for category in order:
            for change in by_category.get(category, []):
                c = change.classification
                assert c is not None
                tool = observed[change.name]
                props = sorted(_properties(tool["input_schema"]))
                required = sorted(tool["input_schema"].get("required") or [])
                lines += [
                    f"### `{change.name}` — {c.category}",
                    "",
                    f"- Suggested: `denied`, mutates `{str(c.suggested_mutates).lower()}`",
                    f"- Flags: {', '.join(c.flags) or 'none'}",
                    f"- Inputs: {', '.join(props) or 'none'}"
                    + (f" (required: {', '.join(required)})" if required else ""),
                    f"- Annotations: {_short(tool.get('annotations') or {})}",
                    f"- Why: {'; '.join(c.reasons)}",
                    f"- Note: {c.note}",
                    "",
                    "  > "
                    + (tool.get("description") or "(no description)")
                    .strip()
                    .replace("\n", "\n  > ")[:1200],
                    "",
                ]
    if removed:
        lines += ["", "## Removed tools", ""]
        for change in removed:
            lines.append(
                f"- `{change.name}` (was `{change.disposition}`)"
                + (
                    " — an ALLOWED capability disappears; consumers calling it will be refused"
                    if change.disposition == "allowed"
                    else ""
                )
            )
    if changed:
        lines += ["", "## Changed tools", ""]
        for change in sorted(
            changed, key=lambda c: (not c.risk, c.disposition != "allowed", c.name)
        ):
            head = f"### `{change.name}` ({change.disposition})"
            if change.risk:
                head += " — NEEDS REVIEW"
            lines += [head, ""]
            for item in change.risk:
                lines.append(f"- **{item}**")
            if change.input_changes:
                lines.append("- Input schema:")
                lines += [f"    - {c.render()}" for c in change.input_changes]
            if change.output_changes:
                lines.append("- Output schema:")
                lines += [f"    - {c.render()}" for c in change.output_changes]
            if change.annotation_changes:
                lines.append(f"- Annotations: {'; '.join(change.annotation_changes)}")
            if change.description_changed:
                lines.append("- Description text changed")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build_worksheet(diff: SurfaceDiff, candidate: Mapping[str, Any]) -> dict[str, Any]:
    added: dict[str, Any] = {}
    for change in diff.of("added"):
        c = change.classification
        assert c is not None
        added[change.name] = {
            "suggested_category": c.category,
            "risk_flags": list(c.flags),
            "why": list(c.reasons),
            "capability": change.name,
            "disposition": "denied",
            "mutates": c.suggested_mutates,
            "rationale": "",
            "reviewed": False,
        }
    removed = {
        change.name: {"was": change.disposition, "acknowledged": False}
        for change in diff.of("removed")
    }
    changed = {
        change.name: {
            "risk": change.risk,
            "input_changes": [c.render() for c in change.input_changes],
            "action": "keep",
            "rationale": "",
            "reviewed": False,
        }
        for change in diff.of("changed")
        if change.risk
    }
    return {
        "format": WORKSHEET_FORMAT,
        "candidate_sha256": diff.candidate_sha256,
        "base_manifest_digest": diff.manifest_digest,
        "instructions": (
            "Decide each entry. For added tools set disposition (allowed|denied), mutates, a "
            "rationale, and reviewed=true. Trading-shaped tools cannot be allowed. For removed "
            "tools set acknowledged=true. For changed allowed tools choose action keep|deny, "
            "write a rationale, and set reviewed=true. Then run `tool_review.py apply`."
        ),
        "added": added,
        "removed": removed,
        "changed_allowed": changed,
    }


def build_bundle(diff: SurfaceDiff, candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Everything the web reviewer shows, as data rather than Markdown.

    Carries the same classification and worksheet as `report`/`worksheet`.
    The web page renders it and pre-checks decisions against it, but nothing
    on the web side is authoritative: `apply` recomputes all of it from the
    candidate before writing a manifest.
    """
    observed = {tool["provider_tool_name"]: tool for tool in candidate["tools"]}
    added = []
    for change in diff.of("added"):
        c = change.classification
        assert c is not None
        tool = observed[change.name]
        schema = tool["input_schema"]
        added.append(
            {
                "name": change.name,
                "category": c.category,
                "category_note": c.note,
                "suggested_mutates": c.suggested_mutates,
                "flags": list(c.flags),
                "reasons": list(c.reasons),
                "inputs": sorted(_properties(schema)),
                "required": sorted(schema.get("required") or []),
                "annotations": tool.get("annotations") or {},
                "description": tool.get("description") or "",
                "input_schema": schema,
            }
        )
    changed = [
        {
            "name": change.name,
            "disposition": change.disposition,
            "risk": change.risk,
            "needs_review": bool(change.risk),
            "input_changes": [vars(c) for c in change.input_changes],
            "output_changes": [vars(c) for c in change.output_changes],
            "annotation_changes": change.annotation_changes,
            "description_changed": change.description_changed,
        }
        for change in diff.of("changed")
    ]
    return {
        "format": "rh-mcp-review-bundle/1",
        "candidate_sha256": diff.candidate_sha256,
        "base_manifest_version": diff.manifest_version,
        "base_manifest_digest": diff.manifest_digest,
        "observed_at": candidate["observed_at"],
        "prior_count": diff.prior_count,
        "observed_count": diff.observed_count,
        "added": added,
        "removed": [{"name": c.name, "was": c.disposition} for c in diff.of("removed")],
        "changed": changed,
        "worksheet": build_worksheet(diff, candidate),
    }


def worksheet_from_signed(diff: SurfaceDiff, signed: Mapping[str, Any]) -> dict[str, Any]:
    """Expand the minimal decisions a reviewer signed into a full worksheet.

    The signed form carries only decisions — never a `reviewed` flag, because
    the signature *is* the review. Anything the signature does not cover is
    rebuilt here from the candidate, never taken from the network.
    """
    sheet = build_worksheet(diff, {"tools": []})
    decisions = signed.get("decisions")
    if not isinstance(decisions, Mapping):
        raise ReviewError("signed approval carries no decisions")
    for name, decision in (decisions.get("added") or {}).items():
        if name not in sheet["added"] or not isinstance(decision, Mapping):
            raise ReviewError(f"signed decision for unknown added tool {name!r}")
        sheet["added"][name].update(
            capability=decision.get("capability"),
            disposition=decision.get("disposition"),
            mutates=decision.get("mutates"),
            rationale=decision.get("rationale"),
            reviewed=True,
        )
    for name in decisions.get("removed") or []:
        if name not in sheet["removed"]:
            raise ReviewError(f"signed acknowledgement for unknown removed tool {name!r}")
        sheet["removed"][name]["acknowledged"] = True
    for name, decision in (decisions.get("changed_allowed") or {}).items():
        if name not in sheet["changed_allowed"] or not isinstance(decision, Mapping):
            raise ReviewError(f"signed decision for unknown changed tool {name!r}")
        sheet["changed_allowed"][name].update(
            action=decision.get("action"), rationale=decision.get("rationale"), reviewed=True
        )
    return sheet


# --------------------------------------------------------------------------
# Apply


def _require(condition: bool, message: str, problems: list[str]) -> None:
    if not condition:
        problems.append(message)


def _validate_decisions(diff: SurfaceDiff, decisions: Mapping[str, Any]) -> list[str]:
    problems: list[str] = []
    if decisions.get("format") != WORKSHEET_FORMAT:
        return [f"decision file format is not {WORKSHEET_FORMAT}"]
    _require(
        decisions.get("candidate_sha256") == diff.candidate_sha256,
        "decisions were written for a different candidate (candidate_sha256 mismatch)",
        problems,
    )
    _require(
        decisions.get("base_manifest_digest") == diff.manifest_digest,
        "decisions were written against a different committed manifest",
        problems,
    )
    added = decisions.get("added") or {}
    removed = decisions.get("removed") or {}
    changed = decisions.get("changed_allowed") or {}

    expected_added = {c.name for c in diff.of("added")}
    expected_removed = {c.name for c in diff.of("removed")}
    expected_changed = {c.name for c in diff.of("changed") if c.risk}
    for label, have, want in (
        ("added", set(added), expected_added),
        ("removed", set(removed), expected_removed),
        ("changed_allowed", set(changed), expected_changed),
    ):
        if have != want:
            problems.append(
                f"{label}: decisions cover {sorted(have)}, the candidate needs {sorted(want)}"
            )

    for name, decision in added.items():
        prefix = f"added.{name}"
        _require(decision.get("reviewed") is True, f"{prefix}: reviewed is not true", problems)
        _require(
            decision.get("disposition") in {"allowed", "denied"},
            f"{prefix}: disposition must be allowed or denied",
            problems,
        )
        _require(
            isinstance(decision.get("mutates"), bool), f"{prefix}: mutates must be a bool", problems
        )
        rationale = decision.get("rationale")
        _require(
            isinstance(rationale, str) and len(rationale.strip()) >= 20,
            f"{prefix}: write a rationale (at least 20 characters)",
            problems,
        )
        capability = decision.get("capability")
        _require(
            isinstance(capability, str)
            and re.fullmatch(r"[a-z][a-z0-9_]*", capability or "") is not None,
            f"{prefix}: capability must be a snake_case name",
            problems,
        )
        change = next((c for c in diff.of("added") if c.name == name), None)
        if change is not None and decision.get("disposition") == "allowed":
            c = change.classification
            assert c is not None
            _require(
                c.category != CATEGORY_TRADING,
                f"{prefix}: trading-shaped tools cannot be allowed",
                problems,
            )
            _require(
                not ("READ_ONLY_HINT_CONFLICT" in c.flags and decision.get("mutates") is False),
                f"{prefix}: allowed as non-mutating although its shape says it writes",
                problems,
            )
            if c.category in {CATEGORY_MUTATION, CATEGORY_ACCOUNT_CONTROL, CATEGORY_UNKNOWN}:
                _require(
                    decision.get("mutates") is True,
                    f"{prefix}: a write-shaped tool allowed with mutates=false",
                    problems,
                )
    for name, decision in removed.items():
        _require(
            decision.get("acknowledged") is True,
            f"removed.{name}: acknowledged is not true",
            problems,
        )
    for name, decision in changed.items():
        prefix = f"changed_allowed.{name}"
        _require(decision.get("reviewed") is True, f"{prefix}: reviewed is not true", problems)
        _require(
            decision.get("action") in {"keep", "deny"},
            f"{prefix}: action must be keep or deny",
            problems,
        )
        rationale = decision.get("rationale")
        _require(
            isinstance(rationale, str) and len(rationale.strip()) >= 20,
            f"{prefix}: write a rationale (at least 20 characters)",
            problems,
        )
    return problems


def _next_version(previous: str, observed_at: str) -> str:
    day = observed_at[:10].replace("-", ".")
    if not previous.startswith(day):
        return day
    tail = previous[len(day) :].lstrip(".")
    return f"{day}.{int(tail) + 1 if tail.isdigit() else 1}"


def apply_decisions(
    candidate: Mapping[str, Any],
    decisions: Mapping[str, Any],
    manifest_path: Path,
    *,
    reviewer: str,
    reviewed_at: str | None = None,
) -> dict[str, Any]:
    """Return the reviewed manifest document. Raises `ReviewError` if it must not."""
    diff = diff_surface(candidate, manifest_path)
    if not diff.needs_review:
        raise ReviewError(
            "nothing here needs a human review; use refresh_manifest.py for a same-set refresh"
        )
    problems = _validate_decisions(diff, decisions)
    if problems:
        raise ReviewError("decisions are incomplete:\n  " + "\n  ".join(problems))
    if not reviewer.strip():
        raise ReviewError("a reviewer name is required")

    previous = load_manifest_file(manifest_path)
    prior = {entry.provider_tool_name: entry for entry in previous.entries}
    added = decisions.get("added") or {}
    changed = decisions.get("changed_allowed") or {}

    capabilities_seen: set[str] = set()
    entries: list[dict[str, Any]] = []
    for tool in sorted(candidate["tools"], key=lambda t: t["provider_tool_name"]):
        name = tool["provider_tool_name"]
        if name in added:
            decision = added[name]
            capability = decision["capability"]
            disposition = decision["disposition"]
            mutates = decision["mutates"]
            rationale = decision["rationale"].strip()
        else:
            kept = prior[name]
            capability, disposition = kept.capability, kept.disposition
            mutates, rationale = kept.mutates, kept.rationale
            if name in changed and changed[name]["action"] == "deny":
                disposition = "denied"
                rationale = f"{rationale} Denied on review: {changed[name]['rationale'].strip()}"
        if capability in capabilities_seen:
            raise ReviewError(f"capability name {capability!r} is used twice")
        capabilities_seen.add(capability)
        description = tool.get("description") or ""
        annotations = tool.get("annotations") or {}
        entries.append(
            {
                "capability": capability,
                "disposition": disposition,
                "mutates": mutates,
                "rationale": rationale,
                "provider_tool_name": name,
                "description": description,
                "input_schema": tool["input_schema"],
                "output_schema": tool.get("output_schema"),
                "annotations": annotations,
                "schema_digest": tool_schema_digest(
                    name, tool["input_schema"], tool.get("output_schema")
                ),
                "metadata_digest": tool_metadata_digest(description, annotations),
            }
        )

    surface = ObservedSurface(
        tools=tuple(
            ObservedTool(
                name=e["provider_tool_name"],
                description=e["description"],
                input_schema=e["input_schema"],
                output_schema=e["output_schema"],
                annotations=e["annotations"],
            )
            for e in entries
        ),
        complete=True,
    )
    document: dict[str, Any] = {
        "manifest_format_version": previous.manifest_format_version,
        "canonicalization_version": previous.canonicalization_version,
        "digest_algorithm": previous.digest_algorithm,
        "manifest_version": _next_version(previous.manifest_version, candidate["observed_at"]),
        "provider_surface_digest": provider_surface_digest(surface),
        "observed_at": candidate["observed_at"],
        # A review did happen here, so it is stamped — unlike a refresh.
        "reviewer": {
            "name": reviewer.strip(),
            "reviewed_at": reviewed_at or datetime.now(UTC).isoformat(),
        },
        "entries": entries,
    }
    document[FULL_MANIFEST_DIGEST_FIELD] = compute_full_manifest_digest(document)
    try:
        reloaded = load_manifest_text(json.dumps(document))
    except GatewayError as exc:
        raise ReviewError(f"the reviewed manifest does not load: {exc.message}") from None
    if reloaded.digest != document[FULL_MANIFEST_DIGEST_FIELD]:  # pragma: no cover
        raise ReviewError("the reviewed manifest does not reload to its own digest")
    return document


def summarize_apply(previous_path: Path, document: Mapping[str, Any]) -> list[str]:
    previous = load_manifest_file(previous_path)
    before = {e.provider_tool_name: e.disposition for e in previous.entries}
    after = {e["provider_tool_name"]: e["disposition"] for e in document["entries"]}
    newly_allowed = sorted(
        n for n, d in after.items() if d == "allowed" and before.get(n) != "allowed"
    )
    newly_denied = sorted(
        n for n, d in after.items() if d == "denied" and before.get(n) == "allowed"
    )
    allowed = sum(1 for d in after.values() if d == "allowed")
    return [
        f"tools: {len(before)} -> {len(after)}; allowed {allowed}, denied {len(after) - allowed}",
        f"newly allowed: {newly_allowed or 'none'}",
        f"allowed -> denied: {newly_denied or 'none'}",
        f"manifest_version: {previous.manifest_version} -> {document['manifest_version']}",
        f"digest: {previous.digest}",
        f"     -> {document[FULL_MANIFEST_DIGEST_FIELD]}",
        "",
        "Next: update SHIPPED_DIGEST and the pinned input tables in tests/test_manifest.py,",
        "README, CHANGELOG and a manifest-reviews/ record deliberately (DESIGN §9, §12.4).",
    ]


# --------------------------------------------------------------------------
# CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tool_review", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    report = sub.add_parser("report", help="print a readable diff with suggested categories")
    report.add_argument("candidate", type=Path)
    report.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    report.add_argument("--json", action="store_true", help="emit the worksheet JSON instead")

    sheet = sub.add_parser("worksheet", help="write a decision file to fill in")
    sheet.add_argument("candidate", type=Path)
    sheet.add_argument("-o", "--output", type=Path, required=True)
    sheet.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)

    apply = sub.add_parser("apply", help="write the reviewed manifest from filled decisions")
    apply.add_argument("candidate", type=Path)
    apply.add_argument("decisions", type=Path)
    apply.add_argument("--manifest", type=Path, default=PACKAGED_MANIFEST_PATH)
    apply.add_argument("--reviewer", required=True, help="the human who made the decisions")
    apply.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    try:
        candidate = load_candidate(args.candidate)
        if args.command == "report":
            diff = diff_surface(candidate, args.manifest)
            if args.json:
                print(json.dumps(build_worksheet(diff, candidate), indent=2, ensure_ascii=False))
            else:
                print(render_report(diff, candidate), end="")
        elif args.command == "worksheet":
            diff = diff_surface(candidate, args.manifest)
            if args.output.exists():
                raise ReviewError(f"{args.output} exists; refusing to overwrite a filled worksheet")
            args.output.write_text(
                json.dumps(build_worksheet(diff, candidate), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            print(f"wrote {args.output}: {len(diff.needs_review)} item(s) to decide")
        else:
            try:
                decisions = json.loads(args.decisions.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ReviewError(f"{args.decisions} is not readable JSON: {exc}") from None
            document = apply_decisions(candidate, decisions, args.manifest, reviewer=args.reviewer)
            for line in summarize_apply(args.manifest, document):
                print(line)
            if not args.dry_run:
                args.manifest.write_text(
                    json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                print(f"\nwrote {args.manifest}")
    except ReviewError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


# ---------------------------------------------------------------------------
# Permission changes to tools that are already reviewed
#
# The web review site can also open or close a tool the manifest already
# knows. Nothing about the tool itself changes — not its schema, not whether
# it mutates — only `disposition`, with the reason appended to the rationale.
# Opening a tool is held to the same rules as allowing a new one.

PERMISSION_CHANGE_KIND = "permission_change"


# Tools a review decided must share one disposition (tests/test_manifest.py
# pins each pair together). A change that would split one is refused here,
# rather than as a red release PR later. Mirrored in review-site/src/lib.js.
PAIRED_TOOLS: tuple[tuple[str, str], ...] = (
    ("get_limited_margin_upgrade_info", "get_option_level_upgrade_info"),
)


def validate_permission_change(manifest_path: Path, signed: Mapping[str, Any]) -> list[str]:
    """Problems with a signed permission change, or an empty list."""
    problems: list[str] = []
    if signed.get("kind") != PERMISSION_CHANGE_KIND:
        return ["this is not a permission change"]
    previous = load_manifest_file(manifest_path)
    _require(
        signed.get("base_manifest_digest") == previous.digest,
        "the change was made against a different committed manifest",
        problems,
    )
    changes = signed.get("changes")
    if not isinstance(changes, Mapping) or not changes:
        return [*problems, "the change names no tools"]
    by_capability = {
        entry.capability or entry.provider_tool_name: entry for entry in previous.entries
    }
    for capability, change in changes.items():
        prefix = f"changes.{capability}"
        entry = by_capability.get(capability)
        if entry is None or not isinstance(change, Mapping):
            problems.append(f"{prefix}: no such reviewed tool")
            continue
        disposition = change.get("disposition")
        if disposition not in {"allowed", "denied"}:
            problems.append(f"{prefix}: disposition must be allowed or denied")
            continue
        _require(
            disposition != entry.disposition,
            f"{prefix}: the tool is already {entry.disposition}",
            problems,
        )
        rationale = change.get("rationale")
        _require(
            isinstance(rationale, str) and len(rationale.strip()) >= 20,
            f"{prefix}: write a rationale (at least 20 characters)",
            problems,
        )
        if disposition == "allowed":
            c = classify_tool(
                entry.provider_tool_name,
                entry.input_schema,
                entry.annotations,
                entry.description,
            )
            _require(
                c.category != CATEGORY_TRADING,
                f"{prefix}: trading-shaped tools cannot be allowed",
                problems,
            )
            _require(
                not ("READ_ONLY_HINT_CONFLICT" in c.flags and not entry.mutates),
                f"{prefix}: reviewed as non-mutating although its shape says it writes",
                problems,
            )
            if c.category in {CATEGORY_MUTATION, CATEGORY_ACCOUNT_CONTROL, CATEGORY_UNKNOWN}:
                _require(
                    entry.mutates,
                    f"{prefix}: a write-shaped tool is recorded with mutates=false",
                    problems,
                )
    after: dict[str, Any] = {n: e.disposition for n, e in by_capability.items()}
    for capability, change in changes.items():
        if capability in after and isinstance(change, Mapping):
            after[capability] = change.get("disposition")
    for first, second in PAIRED_TOOLS:
        if first in after and second in after:
            _require(
                after[first] == after[second],
                f"{first} and {second} are reviewed as a pair: change both together",
                problems,
            )
    return problems


def apply_permission_change(
    manifest_path: Path,
    signed: Mapping[str, Any],
    *,
    reviewer: str,
    reviewed_at: str | None = None,
) -> dict[str, Any]:
    """Return the manifest with the signed permission changes applied."""
    problems = validate_permission_change(manifest_path, signed)
    if problems:
        raise ReviewError("permission change refused:\n  " + "\n  ".join(problems))
    if not reviewer.strip():
        raise ReviewError("a reviewer name is required")
    document: dict[str, Any] = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    when = reviewed_at or datetime.now(UTC).isoformat()
    changes = signed["changes"]
    for entry in document["entries"]:
        change = changes.get(entry.get("capability") or entry["provider_tool_name"])
        if change is None:
            continue
        verb = "Allowed" if change["disposition"] == "allowed" else "Denied"
        entry["disposition"] = change["disposition"]
        entry["rationale"] = (
            f"{entry['rationale']} {verb} on web review {when[:10]}: {change['rationale'].strip()}"
        )
    document["manifest_version"] = _next_version(document["manifest_version"], when)
    document["reviewer"] = {"name": reviewer.strip(), "reviewed_at": when}
    document.pop(FULL_MANIFEST_DIGEST_FIELD, None)
    document[FULL_MANIFEST_DIGEST_FIELD] = compute_full_manifest_digest(document)
    try:
        reloaded = load_manifest_text(json.dumps(document))
    except GatewayError as exc:
        raise ReviewError(f"the changed manifest does not load: {exc.message}") from None
    if reloaded.digest != document[FULL_MANIFEST_DIGEST_FIELD]:  # pragma: no cover
        raise ReviewError("the changed manifest does not reload to its own digest")
    return document
