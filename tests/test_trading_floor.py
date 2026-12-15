"""The manifest-independent trading floor (`rh_mcp.trading_floor`).

Calibrated in both directions against the reviewed manifest, so a provider
rename that slips an order tool past the floor, or a floor change that starts
refusing an allowed read, fails here rather than in production.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from rh_mcp.errors import ErrorCode, GatewayError
from rh_mcp.manifest import PACKAGED_MANIFEST_PATH, load_active_manifest, load_manifest_text
from rh_mcp.trading_floor import (
    ORDER_ARGUMENT_NAMES,
    READ_FILTER_ARGUMENT_NAMES,
    is_plain_read_name,
    is_trading_shaped,
    name_tokens,
    refuses_call,
    trading_name_reasons,
)
from tests.support import build_entry, build_manifest, dumps
from tests.synthetic import SyntheticServer, open_session

# Every reviewed tool that can place, cancel, review, preview or exercise an
# order. Written as a literal: a table derived from the floor agrees with it.
ORDER_TOOLS = frozenset(
    {
        "cancel_crypto_order",
        "cancel_equity_order",
        "cancel_option_exercise",
        "cancel_option_order",
        "exercise_option",
        "place_crypto_order",
        "place_equity_order",
        "place_option_order",
        "preview_crypto_order",
        "review_equity_order",
        "review_option_order",
    }
)


def test_no_allowed_tool_is_trading_shaped() -> None:
    manifest = load_active_manifest()
    shaped = [
        entry.provider_tool_name
        for entry in manifest.entries
        if entry.disposition == "allowed"
        and is_trading_shaped(entry.provider_tool_name, entry.input_schema)
    ]
    assert shaped == []


def test_every_order_tool_is_trading_shaped_and_denied() -> None:
    entries = {entry.provider_tool_name: entry for entry in load_active_manifest().entries}
    assert ORDER_TOOLS <= set(entries)
    for name in ORDER_TOOLS:
        assert is_trading_shaped(name, entries[name].input_schema), name
        assert entries[name].disposition == "denied", name


@pytest.mark.parametrize(
    "name",
    [
        "place_equity_order",
        "PlaceEquityOrder",
        "submit-crypto-order",
        "replace_option_order",
        "transfer_funds",
        "initiate_ach_deposit",
        "liquidate_position",
        "review_order",
        "close_position",
        "buy_crypto",
        "sell_all_shares",
        "roll_option",
    ],
)
def test_trading_names_are_refused(name: str) -> None:
    assert trading_name_reasons(name)
    assert refuses_call(name, {})


@pytest.mark.parametrize(
    "name", ["get_equity_orders", "get_option_orders", "list_trades", "get_portfolio", "search"]
)
def test_order_history_reads_are_not_refused_by_name(name: str) -> None:
    assert trading_name_reasons(name) == ()


@pytest.mark.parametrize(
    "name", ["get_short_interest", "get_buy_sell_ratings", "get_market_close", "list_closed_lots"]
)
def test_plausible_reads_are_not_refused_forever(name: str) -> None:
    """The floor cannot be overridden, so a false positive is permanent."""
    assert not refuses_call(name, {"symbol": "AAPL"})


@pytest.mark.parametrize(
    "key",
    sorted(ORDER_ARGUMENT_NAMES - READ_FILTER_ARGUMENT_NAMES),
)
def test_order_ticket_arguments_are_refused_on_any_name(key: str) -> None:
    assert refuses_call("get_equity_quotes", {"symbols": ["AAPL"], key: "x"})
    assert is_trading_shaped("get_equity_orders", {"properties": {key: {}}})
    assert not refuses_call("get_equity_quotes", {"symbols": ["AAPL"]})


@pytest.mark.parametrize("key", sorted(READ_FILTER_ARGUMENT_NAMES))
def test_a_plain_read_may_filter_by_an_order_word(key: str) -> None:
    """Robinhood added `side` to `get_equity_orders` as a history filter."""
    schema = {"type": "object", "properties": {key: {"type": "string"}, "limit": {}}}
    assert not is_trading_shaped("get_equity_orders", schema)
    assert not refuses_call("get_equity_orders", {key: "buy", "limit": 50})
    # A filter beside a size or a price is a ticket again.
    assert is_trading_shaped("get_equity_orders", {"properties": {key: {}, "quantity": {}}})
    assert refuses_call("get_equity_orders", {key: "buy", "quantity": 1})


@pytest.mark.parametrize(
    "name",
    ["synthetic_quote", "update_watchlist", "set_alert", "preview_scan", "orders", "getaway"],
)
def test_only_a_get_or_list_name_keeps_its_filters(name: str) -> None:
    assert is_trading_shaped(name, {"properties": {"side": {}}})
    assert refuses_call(name, {"side": "buy"})


@pytest.mark.parametrize("name", ["get_and_place_equity_order", "list_then_cancel", "get_transfer"])
def test_a_read_prefix_does_not_excuse_a_trading_name(name: str) -> None:
    assert not is_plain_read_name(name)
    assert is_trading_shaped(name, {"properties": {"side": {}}})


def test_the_filter_words_are_few_and_none_sizes_prices_or_moves_money() -> None:
    assert READ_FILTER_ARGUMENT_NAMES < ORDER_ARGUMENT_NAMES
    assert READ_FILTER_ARGUMENT_NAMES == {
        "side",
        "order_type",
        "time_in_force",
        "market_hours",
        "position_effect",
    }


def test_nested_order_ticket_arguments_are_refused() -> None:
    assert refuses_call("get_equity_quotes", {"request": {"order": [{"quantity": 1}]}})
    assert refuses_call("synthetic_quote", {"request": {"order": [{"side": "buy"}]}})
    assert not refuses_call("get_equity_quotes", {"filter": {"symbols": ["AAPL"]}})
    deep: dict[str, Any] = {"quantity": 1}
    for _ in range(200):
        deep = {"next": [deep]}
    assert refuses_call("get_equity_quotes", deep)
    loop: dict[str, Any] = {}
    loop["self"] = loop
    assert refuses_call("get_equity_quotes", loop)


def test_a_nested_order_ticket_schema_is_trading_shaped() -> None:
    schema = {
        "type": "object",
        "properties": {"request": {"type": "array", "items": {"properties": {"quantity": {}}}}},
    }
    assert is_trading_shaped("synthetic_quote", schema)
    assert not is_trading_shaped("synthetic_quote", {"properties": {"symbol": {}}})


def test_name_tokens_split_every_spelling() -> None:
    assert name_tokens("placeEquity-Order_v2") == ("place", "equity", "order", "v2")


def test_a_manifest_that_allows_an_order_tool_does_not_load() -> None:
    entry = build_entry(
        provider_tool_name="place_equity_order",
        capability="place_order",
        description="synthetic",
        input_schema={
            "type": "object",
            "properties": {"symbol": {"type": "string"}},
            "additionalProperties": False,
        },
        rationale="Reviewed wrongly, on purpose, for this test.",
    )
    with pytest.raises(GatewayError) as caught:
        load_manifest_text(dumps(build_manifest(entries=[entry])))
    assert "trading-shaped" in caught.value.message


def test_a_manifest_that_allows_an_order_argument_does_not_load() -> None:
    entry = build_entry(
        provider_tool_name="synthetic_quote",
        capability="quote",
        description="synthetic",
        input_schema={
            "type": "object",
            "properties": {"quantity": {"type": "number"}},
            "additionalProperties": False,
        },
        rationale="Reviewed wrongly, on purpose, for this test.",
    )
    with pytest.raises(GatewayError):
        load_manifest_text(dumps(build_manifest(entries=[entry])))


def test_the_shipped_manifest_still_loads() -> None:
    assert json.loads(PACKAGED_MANIFEST_PATH.read_text())["entries"]
    assert load_active_manifest().entries


async def _private_call(server: SyntheticServer, name: str, arguments: dict[str, Any]) -> Any:
    async with open_session(server) as session:
        return await session.call_tool(name, arguments, output_schema=None)


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("place_equity_order", {"symbol": "AAPL"}),
        ("synthetic_alpha_read", {"side": "buy", "quantity": "100"}),
    ],
)
def test_the_private_session_refuses_trading_before_the_wire(
    name: str, arguments: dict[str, Any]
) -> None:
    """The underscore residual, narrowed: the raw pipe will not send an order.

    This is the exact call the v0.2.0 reviewer demonstrated against a synthetic
    server through `_open_provider_session`. It now stops before `tools/call`.
    """
    server = SyntheticServer()
    with pytest.raises(GatewayError) as caught:
        asyncio.run(_private_call(server, name, arguments))
    assert caught.value.code is ErrorCode.CAPABILITY_DENIED
    assert "tools/call" not in server.methods


def test_the_private_session_still_sends_an_ordinary_read() -> None:
    server = SyntheticServer()
    asyncio.run(_private_call(server, "synthetic_alpha_read", {}))
    assert "tools/call" in server.methods
