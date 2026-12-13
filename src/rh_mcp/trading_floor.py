"""A manifest-independent floor under every provider call: no trading shapes.

The reviewed manifest is the security boundary for everything that goes
through `RobinhoodGateway.invoke`. Two paths do not go through it, and both
have been written down as residuals rather than fixed:

* A caller that imports underscore-prefixed internals by name can open the
  raw provider session and call any tool name it likes (README, "One residual
  risk"; security reviews v0.2.0 P2 and 0.3.3 P2-1).
* A human review can be wrong. A tool whose name or schema is plainly an order
  can be marked `allowed` by mistake, and the digests will happily seal that
  mistake.

This module is the floor beneath both. It knows nothing about the manifest,
so it cannot be swapped out by injecting a different one, and it is
deliberately crude: it refuses **names** and **argument keys** that are shaped
like trading — placing, cancelling, replacing, reviewing or previewing an
order; exercising an option; moving money. It does not try to decide what is
safe. It only decides what is never acceptable on this gateway, whose stated
boundary is "no trading" (DESIGN §1).

What it does not do, stated so nobody over-reads it: a caller that builds its
own MCP client from the stored token never touches this code. In-process
separation is still not the boundary (DESIGN §3). The floor closes the
realistic failure — a buggy adapter that imports `_open_provider_session` and
passes `place_equity_order` — and the review mistake, not a hostile process.

Calibrated against the reviewed manifest `2026.09.30`: no allowed entry
matches, and every live order, order-review, order-preview, exercise and
cancel tool does. Both directions are asserted in `tests/test_trading_floor.py`
so a provider rename or a review error surfaces in CI.

Stdlib only; imported by the transport and by the offline review tooling.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Final

# Name tokens that make a tool trading- or funds-shaped on their own.
#
# The floor cannot be overridden by a review, so a false positive denies a tool
# forever. Words a legitimate read plausibly carries (`buy`/`sell` ratings,
# `short` interest, a dividend `amount`) are left to the classifier, which
# flags rather than refuses; the order-ticket argument names below and the
# `order` noun catch the real order tools without them.
TRADING_VERB_TOKENS: Final[frozenset[str]] = frozenset(
    {
        "place",
        "cancel",
        "replace",
        "modify",
        "amend",
        "submit",
        "exercise",
        "liquidate",
        "transfer",
        "withdraw",
        "withdrawal",
        "deposit",
        "wire",
        "ach",
        "payout",
    }
)

# Tokens that act on a position without naming an order. They are refused
# only when the name is not a plain `get_`/`list_` read, so `get_buy_sell_ratings`
# and `get_market_close` stay reviewable while `close_position` and `buy_crypto`
# do not: such a tool needs no order-ticket argument to trade.
POSITION_ACTION_TOKENS: Final[frozenset[str]] = frozenset(
    {"buy", "sell", "close", "roll", "convert", "redeem"}
)

# Tokens naming an order. An order-named tool is trading-shaped unless it is a
# plain `get_`/`list_` read of order history (`get_equity_orders`).
ORDER_NOUN_TOKENS: Final[frozenset[str]] = frozenset({"order", "orders", "trade", "trades"})
READ_PREFIX_TOKENS: Final[frozenset[str]] = frozenset({"get", "list"})

# Argument keys, at any depth, that only an order ticket needs. None of the 46
# allowed tools declares any of them; every equity/option/crypto order tool
# declares several.
ORDER_ARGUMENT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "side",
        "quantity",
        "dollar_amount",
        "limit_price",
        "stop_price",
        "trail_amount",
        "trail_percent",
        "time_in_force",
        "market_hours",
        "legs",
        "tax_lots",
        "ref_id",
        "allow_shorts",
        "order_type",
        "position_effect",
        "destination_account",
        "source_account",
    }
)

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def name_tokens(name: str) -> tuple[str, ...]:
    """Lower-case `snake`/`kebab`/`camel` name tokens."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return tuple(token for token in _TOKEN_SPLIT.split(spaced.lower()) if token)


def trading_name_reasons(name: str) -> tuple[str, ...]:
    """Why a tool *name* is trading-shaped; empty when it is not."""
    tokens = name_tokens(name)
    reasons: list[str] = []
    verbs = sorted(set(tokens) & TRADING_VERB_TOKENS)
    if verbs:
        reasons.append(f"name contains trading verb(s): {', '.join(verbs)}")
    nouns = sorted(set(tokens) & ORDER_NOUN_TOKENS)
    if nouns and (not tokens or tokens[0] not in READ_PREFIX_TOKENS):
        reasons.append(f"name refers to {', '.join(nouns)} without a read prefix")
    actions = sorted(set(tokens) & POSITION_ACTION_TOKENS)
    if actions and tokens[0] not in READ_PREFIX_TOKENS:
        reasons.append(f"name acts on a position without a read prefix: {', '.join(actions)}")
    return tuple(reasons)


def order_argument_names(names: Iterable[str]) -> tuple[str, ...]:
    """The order-ticket argument names among `names`, sorted."""
    return tuple(sorted({name for name in names if name.lower() in ORDER_ARGUMENT_NAMES}))


# The walks below are iterative, so depth costs nothing, and bounded by the
# number of nodes visited, so a self-referencing Python object cannot spin
# them. Past the bound the floor refuses rather than stop looking; the
# transport's own size and depth limits (DESIGN §8) are far below it.
_MAX_NODES: Final = 200_000


def _schema_property_names(schema: Any) -> Iterable[str]:
    """Property names a schema declares at any depth (objects and array items)."""
    stack: list[Any] = [schema]
    visited = 0
    while stack:
        node = stack.pop()
        if not isinstance(node, Mapping):
            continue
        visited += 1
        if visited > _MAX_NODES:
            raise ValueError("schema is too large to check")
        properties = node.get("properties")
        if isinstance(properties, Mapping):
            for key, value in properties.items():
                yield str(key)
                stack.append(value)
        for keyword in ("items", "additionalProperties"):
            stack.append(node.get(keyword))
        for keyword in ("anyOf", "oneOf", "allOf", "prefixItems"):
            branches = node.get(keyword)
            if isinstance(branches, list | tuple):
                stack.extend(branches)


def _argument_keys(arguments: Any) -> Iterable[str]:
    """Mapping keys anywhere inside call arguments."""
    stack: list[Any] = [arguments]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _MAX_NODES:
            raise ValueError("arguments are too large to check")
        if isinstance(node, Mapping):
            for key, item in node.items():
                yield str(key)
                stack.append(item)
        elif isinstance(node, list | tuple):
            stack.extend(node)


def schema_order_arguments(input_schema: Any) -> tuple[str, ...]:
    """Order-ticket property names an input schema declares, at any depth.

    A ticket wrapped in an object (`{"order": {"side": ...}}`) is still a
    ticket. A schema too large to check is reported as one.
    """
    try:
        return order_argument_names(_schema_property_names(input_schema))
    except ValueError:
        return ("<too large to check>",)


def is_trading_shaped(name: str, input_schema: Any = None) -> bool:
    """True when the name or the declared input looks like an order or a transfer."""
    return bool(trading_name_reasons(name) or schema_order_arguments(input_schema))


def refuses_call(name: str, arguments: Mapping[str, Any]) -> bool:
    """The transport's check: refuse a trading-shaped name or argument key."""
    if trading_name_reasons(name):
        return True
    try:
        return bool(order_argument_names(_argument_keys(arguments)))
    except ValueError:
        return True


__all__ = [
    "ORDER_ARGUMENT_NAMES",
    "is_trading_shaped",
    "name_tokens",
    "order_argument_names",
    "refuses_call",
    "schema_order_arguments",
    "trading_name_reasons",
]
