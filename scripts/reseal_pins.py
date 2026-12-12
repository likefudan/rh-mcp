"""Re-pin the shipped-manifest tests after a passkey-signed permission change.

`tests/test_manifest.py` pins the allowed set by literal tables and counts,
on purpose: a table built from the manifest it checks agrees with every
change to it. That is still the rule here. A permission change moves only
`disposition`, so this script:

* refuses unless the previous and the new manifest differ in `disposition`
  (and the review bookkeeping fields) alone — every schema, digest family and
  `mutates` must be byte-identical;
* keeps every pinned row of a tool that stays allowed, and checks that the
  value it would derive for that row equals the pinned literal — a
  disagreement means the manifest moved somewhere other than `disposition`,
  and it stops;
* adds rows only for tools the signed change opened, and removes rows only for
  tools it closed;
* rewrites the counts that follow from the allowed set.

The human decision is the passkey signature on exactly those tools; this only
carries it into the test literals so the release PR is mechanical.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from rh_mcp.manifest import ManifestEntry, load_manifest_text  # noqa: E402

# Fields a permission change may move. Everything else must be identical.
_ENTRY_FIELDS_ALLOWED_TO_MOVE = {"disposition", "rationale"}
_DOCUMENT_FIELDS_ALLOWED_TO_MOVE = {
    "manifest_version",
    "reviewer",
    "entries",
    "full_manifest_digest",
}


class ResealError(RuntimeError):
    pass


def _constraint_digest(schema: object) -> str:
    from tests.test_manifest import constraint_only

    from rh_mcp.canonical import canonical_digest

    return str(canonical_digest(constraint_only(schema)))


def _names(schema: Mapping[str, Any] | None, key: str) -> frozenset[str]:
    value = (schema or {}).get(key) or ()
    return frozenset(value)


TABLES: dict[str, tuple[Callable[[ManifestEntry], bool], Callable[[ManifestEntry], object]]] = {
    "ALLOWED_WRITE_INPUT_SURFACES": (
        lambda e: e.read_allowed and e.mutates,
        lambda e: (_names(e.input_schema, "properties"), _names(e.input_schema, "required")),
    ),
    "ALLOWED_READ_INPUT_SURFACES": (
        lambda e: e.read_allowed and not e.mutates,
        lambda e: (_names(e.input_schema, "properties"), _names(e.input_schema, "required")),
    ),
    "ALLOWED_INPUT_CONSTRAINT_DIGESTS": (
        lambda e: e.read_allowed,
        lambda e: _constraint_digest(e.input_schema),
    ),
    "ALLOWED_OUTPUT_CONSTRAINT_DIGESTS": (
        lambda e: e.read_allowed,
        lambda e: _constraint_digest(e.output_schema),
    ),
}


def check_disposition_only(previous: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    """Names whose `disposition` changed; raises if anything else moved."""
    for key in set(previous) | set(new):
        if key not in _DOCUMENT_FIELDS_ALLOWED_TO_MOVE and previous.get(key) != new.get(key):
            raise ResealError(f"manifest field {key!r} changed; this is not a permission change")
    old = {e["provider_tool_name"]: e for e in previous["entries"]}
    now = {e["provider_tool_name"]: e for e in new["entries"]}
    if set(old) != set(now):
        raise ResealError("the tool set changed; this is not a permission change")
    changed = []
    for name, entry in now.items():
        for key in set(entry) | set(old[name]):
            if key not in _ENTRY_FIELDS_ALLOWED_TO_MOVE and entry.get(key) != old[name].get(key):
                raise ResealError(f"{name}.{key} changed; this is not a permission change")
        if entry["disposition"] != old[name]["disposition"]:
            changed.append(name)
    if not changed:
        raise ResealError("no disposition changed")
    return sorted(changed)


def _render_value(value: object) -> str:
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, tuple):
        return "(" + ", ".join(_render_value(v) for v in value) + ")"
    if isinstance(value, frozenset):
        if not value:
            return "frozenset()"
        return "frozenset({" + ", ".join(json.dumps(v) for v in sorted(value)) + "})"
    raise ResealError(f"cannot render {value!r}")


def _table_span(text: str, name: str) -> tuple[int, int]:
    start = text.index(f"\n{name}: Final[") + 1
    end = text.index("\n}\n", start) + 3
    return start, end


def _reseal_table(
    text: str,
    name: str,
    entries: list[ManifestEntry],
    opened: set[str],
    closed: set[str],
) -> str:
    select, derive = TABLES[name]
    start, end = _table_span(text, name)
    block = text[start:end]
    header, _, _ = block.partition("{\n")
    pinned: dict[str, object] = eval(  # noqa: S307 - our own literal, no builtins
        block[len(header) :], {"__builtins__": {}, "frozenset": frozenset}
    )
    rows: dict[str, object] = {}
    for entry in entries:
        if not select(entry):
            continue
        capability = entry.capability or entry.provider_tool_name
        derived = derive(entry)
        if capability in pinned:
            if pinned[capability] != derived:
                raise ResealError(f"{name}[{capability!r}] no longer matches its pin")
            rows[capability] = pinned[capability]
        elif capability in opened:
            rows[capability] = derived
        else:
            raise ResealError(f"{name} lacks {capability!r}, which this change did not open")
    for capability in pinned:
        if capability not in rows and capability not in closed:
            raise ResealError(f"{name} would drop {capability!r}, which this change did not close")
    body = "".join(f"    {json.dumps(k)}: {_render_value(v)},\n" for k, v in sorted(rows.items()))
    return text[:start] + header + "{\n" + body + "}\n" + text[end:]


_COUNTS: tuple[tuple[str, Callable[[list[ManifestEntry]], int]], ...] = (
    (r"assert len\(reads\) == \d+", lambda es: sum(e.read_allowed and not e.mutates for e in es)),
    (r"assert len\(writes\) == \d+", lambda es: sum(e.read_allowed and e.mutates for e in es)),
    (r"assert len\(allowed\) == \d+", lambda es: sum(e.read_allowed for e in es)),
    (
        r"assert len\(manifest\.read_capabilities\) == \d+",
        lambda es: sum(e.read_allowed for e in es),
    ),
    (r"assert len\(denied\) == \d+", lambda es: sum(not e.read_allowed and e.mutates for e in es)),
    (
        r"assert sum\(1 for e in manifest\.entries if not e\.read_allowed\) == \d+",
        lambda es: sum(not e.read_allowed for e in es),
    ),
    (
        r"assert sum\(entry\.read_allowed and not entry\.mutates for entry in annotated\) == \d+",
        lambda es: sum(e.read_allowed and not e.mutates for e in es if e.annotations),
    ),
    (
        r"assert sum\(not entry\.read_allowed and not entry\.mutates"
        r" for entry in annotated\) == \d+",
        lambda es: sum(not e.read_allowed and not e.mutates for e in es if e.annotations),
    ),
)


def _reseal_overrides(text: str, decided: Mapping[str, str]) -> str:
    marker = "WEB_REVIEWED_DISPOSITIONS: Final[dict[str, str]] = {"
    start = text.index(marker)
    end = text.index("}", start + len(marker)) + 1
    current: dict[str, str] = eval(  # noqa: S307 - our own literal, no builtins
        text[start + len(marker) - 1 : end], {"__builtins__": {}}
    )
    current.update(decided)
    body = "".join(f"    {json.dumps(k)}: {json.dumps(v)},\n" for k, v in sorted(current.items()))
    return text[:start] + marker + ("\n" + body if body else "") + "}" + text[end:]


def reseal_test_pins(test_path: Path, previous_text: str, new_text: str) -> list[str]:
    previous = json.loads(previous_text)
    new = json.loads(new_text)
    changed = check_disposition_only(previous, new)
    entries = list(load_manifest_text(new_text).entries)
    by_name = {e["provider_tool_name"]: e for e in new["entries"]}
    opened = {
        by_name[n].get("capability") or n for n in changed if by_name[n]["disposition"] == "allowed"
    }
    closed = {
        by_name[n].get("capability") or n for n in changed if by_name[n]["disposition"] != "allowed"
    }
    text = test_path.read_text(encoding="utf-8")
    for name in TABLES:
        text = _reseal_table(text, name, entries, opened, closed)
    text = _reseal_overrides(
        text, {(by_name[n].get("capability") or n): by_name[n]["disposition"] for n in changed}
    )
    for pattern, count in _COUNTS:
        prefix = pattern.split(r" == ")[0].replace("\\", "")
        text, n = re.subn(pattern, f"{prefix} == {count(entries)}", text)
        if n == 0:
            raise ResealError(f"no count matched {pattern!r}")
    test_path.write_text(text, encoding="utf-8")
    subprocess.run(("ruff", "format", "--quiet", str(test_path)), check=False)
    return changed


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="reseal_pins")
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--tests", type=Path, default=REPO_ROOT / "tests/test_manifest.py")
    args = parser.parse_args(argv)
    try:
        changed = reseal_test_pins(
            args.tests,
            args.previous.read_text(encoding="utf-8"),
            args.manifest.read_text(encoding="utf-8"),
        )
    except (ResealError, OSError, ValueError, KeyError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print("re-pinned for: " + ", ".join(changed))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
