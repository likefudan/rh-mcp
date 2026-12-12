import test from "node:test";
import assert from "node:assert/strict";
import { canonicalJson, derToRawSignature, validateDecisions, verifyAssertion } from "../src/lib.js";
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
