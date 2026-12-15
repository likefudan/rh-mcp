import test from "node:test";
import assert from "node:assert/strict";
import { canonicalJson, derToRawSignature, recommendReview, validateDecisions, verifyAssertion } from "../src/lib.js";
import { ORIGIN, RP_ID, bundle, goodSigned, makePasskey, sign } from "./helpers.js";

test("canonical JSON sorts keys and keeps non-ASCII text", () => {
  assert.equal(canonicalJson({ b: [1, true, null], a: "é\"" }), '{"a":"é\\"","b":[1,true,null]}');
  assert.throws(() => canonicalJson({ x: 1.5 }));
});

test("validateDecisions accepts a complete review", () => {
  assert.deepEqual(validateDecisions(bundle(), goodSigned()), []);
});

test("validateDecisions refuses allowing a trading tool", () => {
  const signed = goodSigned();
  signed.decisions.added.place_bond_order.disposition = "allowed";
  assert.ok(validateDecisions(bundle(), signed).some((p) => p.includes("trading-shaped")));
});

test("validateDecisions wants every item decided", () => {
  const signed = goodSigned();
  delete signed.decisions.added.get_bond_quotes;
  signed.decisions.removed = [];
  signed.decisions.changed_allowed.get_portfolio.rationale = "short";
  const problems = validateDecisions(bundle(), signed);
  assert.equal(problems.length, 3);
});

test("a real ES256 assertion verifies, and tampering does not", async () => {
  const passkey = await makePasskey();
  const registry = { rp_id: RP_ID, origin: ORIGIN, passkeys: [passkey.entry] };
  const signed = goodSigned();
  const assertion = await sign(passkey, signed);
  assert.equal((await verifyAssertion(signed, assertion, registry)).name, "Tester");

  const changed = goodSigned();
  changed.decisions.added.place_bond_order.disposition = "allowed";
  await assert.rejects(verifyAssertion(changed, assertion, registry), /does not cover/);
  await assert.rejects(verifyAssertion(signed, await sign(passkey, signed, { origin: "https://evil.example" }), registry), /origin/);
  await assert.rejects(verifyAssertion(signed, await sign(passkey, signed, { rpId: "evil.example" }), registry), /relying party/);
  await assert.rejects(verifyAssertion(signed, await sign(passkey, signed, { flags: 0x01 }), registry), /verification/);
  const stranger = await makePasskey("Stranger");
  await assert.rejects(verifyAssertion(signed, await sign(stranger, signed), registry), /not registered/);
});

test("DER signatures convert to raw r||s", () => {
  const der = new Uint8Array([0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x01, 0x02]);
  const raw = derToRawSignature(der);
  assert.equal(raw[31], 0x80);
  assert.equal(raw[62], 0x01);
  assert.equal(raw[63], 0x02);
});

test("recommendations deny every new tool and pass the decision checks as they stand", () => {
  const b = bundle();
  b.added.push(
    { name: "get_bank_accounts", category: "read", flags: [], suggested_mutates: false },
    { name: "add_legend_drawing", category: "mutation", flags: [], suggested_mutates: true },
  );
  b.changed.push({ name: "get_option_orders", disposition: "allowed", needs_review: true, risk: ["ALLOWED_GAINED_ORDER_ARGUMENTS: quantity"] });
  b.changed.push({ name: "get_equity_orders", disposition: "allowed", needs_review: true, risk: ["ALLOWED_INPUT_WIDENED: side property added", "ALLOWED_READ_GAINED_FILTER_ARGUMENTS: side"] });
  b.changed.push({ name: "get_equity_quotes", disposition: "allowed", needs_review: false, risk: [] });
  const rec = recommendReview(b);
  assert.deepEqual(Object.values(rec.added).map((d) => d.disposition), ["denied", "denied", "denied", "denied"]);
  assert.match(rec.added.place_bond_order.reason_zh, /只能拒绝/);
  assert.match(rec.added.get_bank_accounts.reason_zh, /银行/);
  assert.equal(rec.added.add_legend_drawing.mutates, true);
  assert.equal(rec.changed_allowed.get_portfolio.action, "keep");
  assert.equal(rec.changed_allowed.get_option_orders.action, "deny");
  assert.equal(rec.changed_allowed.get_equity_orders.action, "keep", "a read that only gained a filter stays allowed");
  assert.ok(!("get_equity_quotes" in rec.changed_allowed));
  const strip = (o, keep) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Object.fromEntries(keep.map((f) => [f, v[f]]))]));
  const signed = {
    review_id: "0123456789abcdef",
    candidate_sha256: b.candidate_sha256,
    base_manifest_digest: b.base_manifest_digest,
    decisions: {
      added: strip(rec.added, ["capability", "disposition", "mutates", "rationale"]),
      removed: ["get_scans"],
      changed_allowed: strip(rec.changed_allowed, ["action", "rationale"]),
    },
  };
  assert.deepEqual(validateDecisions(b, signed), []);
});

test("live-order challenge matches ainvest's Python byte for byte (golden vector)", async () => {
  const { readFileSync } = await import("node:fs");
  const golden = JSON.parse(readFileSync(new URL("./live-order-golden.json", import.meta.url), "utf8"));
  const { challengeFor, liveOrderSigned, validateLiveOrderRequest } = await import("../src/lib.js");
  const hex = Buffer.from(await challengeFor(liveOrderSigned(golden.request, golden.decision))).toString("hex");
  assert.equal(hex, golden.challenge_sha256_hex);
  const now = Date.parse(golden.request.issued_at) + 60_000;
  assert.deepEqual(validateLiveOrderRequest(golden.request, { rpId: "trading.llmat.dev", origin: "https://trading.llmat.dev", now }), []);
});
