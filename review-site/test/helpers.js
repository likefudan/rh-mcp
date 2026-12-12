import { b64urlEncode, challengeFor, sha256 } from "../src/lib.js";

export const RP_ID = "trading.llmat.dev";
export const ORIGIN = "https://trading.llmat.dev";

export async function makePasskey(name = "Tester") {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  return {
    privateKey: pair.privateKey,
    entry: { credential_id: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), name, public_key_spki: Buffer.from(spki).toString("base64") },
  };
}

function rawToDer(raw) {
  const int = (bytes) => {
    let b = Array.from(bytes);
    while (b.length > 1 && b[0] === 0 && b[1] < 0x80) b.shift();
    if (b[0] >= 0x80) b.unshift(0);
    return [0x02, b.length, ...b];
  };
  const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))];
  return new Uint8Array([0x30, body.length, ...body]);
}

export async function sign(passkey, signed, { origin = ORIGIN, rpId = RP_ID, flags = 0x05, type = "webauthn.get" } = {}) {
  const clientData = new TextEncoder().encode(JSON.stringify({ type, challenge: b64urlEncode(await challengeFor(signed)), origin, crossOrigin: false }));
  const authData = new Uint8Array(37);
  authData.set(await sha256(new TextEncoder().encode(rpId)), 0);
  authData[32] = flags;
  const message = new Uint8Array([...authData, ...(await sha256(clientData))]);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkey.privateKey, message));
  return {
    credential_id: passkey.entry.credential_id,
    authenticator_data: b64urlEncode(authData),
    client_data_json: b64urlEncode(clientData),
    signature: b64urlEncode(rawToDer(raw)),
  };
}

export function bundle() {
  return {
    format: "rh-mcp-review-bundle/1",
    candidate_sha256: "c".repeat(64),
    base_manifest_digest: "sha256:" + "b".repeat(64),
    base_manifest_version: "2026.09.30",
    observed_at: "2026-12-12T00:00:00+00:00",
    prior_count: 76,
    observed_count: 77,
    added: [
      { name: "get_bond_quotes", category: "read", flags: [], suggested_mutates: false },
      { name: "place_bond_order", category: "trading", flags: ["ORDER_ARGUMENTS"], suggested_mutates: true },
    ],
    removed: [{ name: "get_scans", was: "allowed" }],
    changed: [{ name: "get_portfolio", disposition: "allowed", needs_review: true, risk: ["ALLOWED_INPUT_WIDENED"] }],
  };
}

export function goodSigned(id = "0123456789abcdef") {
  const b = bundle();
  return {
    review_id: id,
    candidate_sha256: b.candidate_sha256,
    base_manifest_digest: b.base_manifest_digest,
    decisions: {
      added: {
        get_bond_quotes: { capability: "get_bond_quotes", disposition: "allowed", mutates: false, rationale: "Reviewed: plain bond quotes read." },
        place_bond_order: { capability: "place_bond_order", disposition: "denied", mutates: true, rationale: "Order placement; never on this gateway." },
      },
      removed: ["get_scans"],
      changed_allowed: { get_portfolio: { action: "keep", rationale: "New field is only a display filter." } },
    },
  };
}
