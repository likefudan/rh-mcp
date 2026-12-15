// Pure helpers shared by the Worker, the browser page and the tests.
//
// Nothing in here is authoritative. The Worker uses these to refuse obviously
// bad input early; the real checks run again in `scripts/review_approval.py`
// and `scripts/tool_review.py` on a GitHub-hosted runner, against passkey
// public keys committed to the repository.

export const APPROVAL_FORMAT = "rh-mcp-review-approval/1";
export const BUNDLE_FORMAT = "rh-mcp-review-bundle/1";
export const REVIEW_ID = /^[0-9a-f]{16}$/;
const CAPABILITY = /^[a-z][a-z0-9_]*$/;
const MIN_RATIONALE = 20;
const WRITE_CATEGORIES = new Set(["mutation", "account_control", "unknown"]);

// Byte-identical to Python's
// json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
// for the values a signed approval holds: objects, arrays, strings, booleans,
// null and integers. Floats are refused rather than risk a formatting split.
export function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("only integers may be signed");
    return String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (typeof value === "object") {
    // Python sorts by code point; JS sorts UTF-16 units. They agree for the
    // ASCII keys used here, and a non-ASCII key is refused.
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      if (/[^\x00-\x7f]/.test(key)) throw new Error("non-ASCII keys are not signed");
    }
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
  }
  throw new Error(`cannot sign a ${typeof value}`);
}

export function b64urlEncode(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(text) {
  if (typeof text !== "string") throw new Error("expected base64url text");
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export function b64Decode(text) {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export async function challengeFor(signed) {
  return sha256(new TextEncoder().encode(canonicalJson(signed)));
}

export function timingSafeEqual(a, b) {
  const x = new TextEncoder().encode(String(a));
  const y = new TextEncoder().encode(String(b));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

// WebAuthn ES256 signatures are DER; WebCrypto wants raw r||s.
export function derToRawSignature(der) {
  const bytes = new Uint8Array(der);
  let offset = 0;
  const expect = (tag) => {
    if (bytes[offset++] !== tag) throw new Error("malformed DER signature");
  };
  const readLength = () => {
    const first = bytes[offset++];
    if (first < 0x80) return first;
    if (first === 0x81) return bytes[offset++];
    throw new Error("malformed DER length");
  };
  expect(0x30);
  const total = readLength();
  if (total + offset !== bytes.length) throw new Error("malformed DER signature length");
  const out = new Uint8Array(64);
  for (const position of [0, 32]) {
    expect(0x02);
    let length = readLength();
    let int = bytes.slice(offset, offset + length);
    offset += length;
    while (int.length > 32 && int[0] === 0) int = int.slice(1);
    if (int.length > 32) throw new Error("integer too long for P-256");
    out.set(int, position + 32 - int.length);
  }
  return out;
}

export function validateDecisions(bundle, signed) {
  const problems = [];
  const need = (ok, message) => ok || problems.push(message);
  const decisions = signed?.decisions ?? {};
  need(signed?.candidate_sha256 === bundle.candidate_sha256, "decisions are for a different candidate");
  need(signed?.base_manifest_digest === bundle.base_manifest_digest, "decisions are for a different base manifest");

  const added = decisions.added ?? {};
  const expectedAdded = bundle.added.map((t) => t.name).sort();
  need(JSON.stringify(Object.keys(added).sort()) === JSON.stringify(expectedAdded), "every added tool needs a decision");
  for (const tool of bundle.added) {
    const d = added[tool.name];
    if (!d) continue;
    const at = `added.${tool.name}`;
    need(d.disposition === "allowed" || d.disposition === "denied", `${at}: choose allowed or denied`);
    need(typeof d.mutates === "boolean", `${at}: mutates must be true or false`);
    need(typeof d.rationale === "string" && d.rationale.trim().length >= MIN_RATIONALE, `${at}: write a rationale (at least ${MIN_RATIONALE} characters)`);
    need(typeof d.capability === "string" && CAPABILITY.test(d.capability), `${at}: capability must be snake_case`);
    if (d.disposition === "allowed") {
      need(tool.category !== "trading", `${at}: trading-shaped tools cannot be allowed`);
      need(!(tool.flags.includes("READ_ONLY_HINT_CONFLICT") && d.mutates === false), `${at}: allowed as non-mutating although its shape says it writes`);
      if (WRITE_CATEGORIES.has(tool.category)) need(d.mutates === true, `${at}: a write-shaped tool allowed with mutates=false`);
    }
  }

  const removed = [...(decisions.removed ?? [])].sort();
  need(JSON.stringify(removed) === JSON.stringify(bundle.removed.map((t) => t.name).sort()), "acknowledge every removed tool");

  const changed = decisions.changed_allowed ?? {};
  const risky = bundle.changed.filter((c) => c.needs_review).map((c) => c.name).sort();
  need(JSON.stringify(Object.keys(changed).sort()) === JSON.stringify(risky), "every widened allowed tool needs keep or deny");
  for (const name of risky) {
    const d = changed[name];
    if (!d) continue;
    need(d.action === "keep" || d.action === "deny", `changed_allowed.${name}: choose keep or deny`);
    need(typeof d.rationale === "string" && d.rationale.trim().length >= MIN_RATIONALE, `changed_allowed.${name}: write a rationale (at least ${MIN_RATIONALE} characters)`);
  }
  return problems;
}

// Mirrors `verify_approval` in scripts/review_approval.py.
export async function verifyAssertion(signed, assertion, registry) {
  const passkey = registry.passkeys.find((p) => p.credential_id === assertion?.credential_id);
  if (!passkey) throw new Error("signed by a passkey that is not registered");
  const authenticatorData = b64urlDecode(assertion.authenticator_data);
  const clientDataBytes = b64urlDecode(assertion.client_data_json);
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
  if (clientData.type !== "webauthn.get") throw new Error("not a WebAuthn authentication");
  if (clientData.origin !== registry.origin) throw new Error("wrong origin");
  if (clientData.crossOrigin === true) throw new Error("cross-origin assertion");
  if (clientData.challenge !== b64urlEncode(await challengeFor(signed))) {
    throw new Error("the signature does not cover these decisions");
  }
  if (authenticatorData.length < 37) throw new Error("authenticator data truncated");
  const rpHash = await sha256(new TextEncoder().encode(registry.rp_id));
  if (!timingSafeEqual(b64urlEncode(authenticatorData.slice(0, 32)), b64urlEncode(rpHash))) {
    throw new Error("wrong relying party");
  }
  const flags = authenticatorData[32];
  if (!(flags & 0x01) || !(flags & 0x04)) throw new Error("user presence and verification required");
  const key = await crypto.subtle.importKey(
    "spki",
    b64Decode(passkey.public_key_spki),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const message = new Uint8Array(authenticatorData.length + 32);
  message.set(authenticatorData, 0);
  message.set(await sha256(clientDataBytes), authenticatorData.length);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    derToRawSignature(b64urlDecode(assertion.signature)),
    message,
  );
  if (!ok) throw new Error("the passkey signature does not verify");
  return passkey;
}

// Cloudflare Access: verify the RS256 JWT the edge attaches to every request.
export async function verifyAccessJwt(token, { teamDomain, audience, allowedEmails, fetchCerts }) {
  if (!token) throw new Error("no Access token");
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) throw new Error("malformed Access token");
  const header = JSON.parse(new TextDecoder().decode(b64urlDecode(h)));
  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(p)));
  if (header.alg !== "RS256") throw new Error("unexpected Access algorithm");
  const certs = await fetchCerts(`https://${teamDomain}/cdn-cgi/access/certs`);
  const jwk = certs.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("unknown Access signing key");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlDecode(s), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new Error("Access token signature invalid");
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp < now) throw new Error("Access token expired");
  if (payload.iss !== `https://${teamDomain}`) throw new Error("Access token issuer mismatch");
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(audience)) throw new Error("Access token audience mismatch");
  const email = String(payload.email ?? "").toLowerCase();
  if (!allowedEmails.includes(email)) throw new Error("this account may not review");
  return email;
}

// GitHub Actions OIDC: a job asks GitHub for a short-lived RS256 token that
// names the repository, the exact workflow file and the ref it runs from.
// The site trusts a job only by those claims, so no shared secret has to be
// copied between the Mac, GitHub and Cloudflare.
export const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";

// A repository name can be released and registered again by someone else; the
// numeric ids cannot. Both are public and are checked beside the name.
export const GITHUB_OWNER_ID = "14082835";
export const GITHUB_REPOSITORY_IDS = {
  "likefudan/rh-mcp": "1316938915",
  "likefudan/ainvest": "1310896837",
};

export async function verifyGithubOidc(token, { audience, repository, workflow, fetchCerts }) {
  if (!token) throw new Error("no GitHub token");
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) throw new Error("malformed GitHub token");
  const header = JSON.parse(new TextDecoder().decode(b64urlDecode(h)));
  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(p)));
  if (header.alg !== "RS256") throw new Error("unexpected GitHub token algorithm");
  const certs = await fetchCerts(`${GITHUB_OIDC_ISSUER}/.well-known/jwks`);
  const jwk = certs.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("unknown GitHub signing key");
  const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, n: jwk.n, e: jwk.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64urlDecode(s), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new Error("GitHub token signature invalid");
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp < now) throw new Error("GitHub token expired");
  if (typeof payload.nbf === "number" && payload.nbf > now + 60) throw new Error("GitHub token not yet valid");
  if (payload.iss !== GITHUB_OIDC_ISSUER) throw new Error("GitHub token issuer mismatch");
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(audience)) throw new Error("GitHub token audience mismatch");
  if (payload.repository !== repository) throw new Error("GitHub token is for another repository");
  const repositoryId = GITHUB_REPOSITORY_IDS[repository];
  if (!repositoryId || String(payload.repository_id) !== repositoryId || String(payload.repository_owner_id) !== GITHUB_OWNER_ID) {
    throw new Error("GitHub token is for a repository with another id");
  }
  if (payload.ref !== "refs/heads/main") throw new Error("GitHub token is not from main");
  if (payload.event_name !== "workflow_dispatch") throw new Error("GitHub token is not from a dispatched run");
  const expected = `${repository}/.github/workflows/${workflow}@refs/heads/main`;
  if (payload.job_workflow_ref !== expected) throw new Error("GitHub token is from another workflow");
  // No workflow that talks to this site runs on a self-hosted runner, and the
  // repositories are meant to have none.
  if (payload.runner_environment !== "github-hosted") throw new Error("GitHub token is not from a GitHub-hosted runner");
  return payload;
}

// The gateway overview: what rh-mcp exposes today, from the reviewed manifest
// on main. Only the fields a reader needs; schemas shrink to argument names.

export const PERMISSION_CHANGE_KIND = "permission_change";

// The reads ainvest projects (ainvest/src: its rh-mcp read projection). Closing
// one breaks the matching ainvest feature, so the page warns before you do.
export const AINVEST_USES = new Set([
  "get_accounts", "get_portfolio", "get_equity_positions", "get_equity_orders",
  "get_equity_quotes", "get_equity_price_book", "get_equity_historicals",
  "get_equity_fundamentals", "get_equity_tradability", "get_financials", "search",
]);

// A hint for the page only. The authority is `tool_review.classify_tool` and
// `rh_mcp.trading_floor`, which run again in GitHub Actions.
const TRADING_TOKENS = new Set(["order", "orders", "exercise", "trade", "buy", "sell", "transfer", "withdraw", "deposit"]);
export function tradingLocked(name) {
  const tokens = String(name).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const verb = tokens[0];
  if (["get", "list", "search"].includes(verb)) return false;
  return tokens.some((t) => TRADING_TOKENS.has(t));
}

export function gatewaySummary(manifest) {
  const tools = (manifest.entries || []).map((e) => {
    const props = e.input_schema && typeof e.input_schema === "object" ? e.input_schema.properties || {} : {};
    const required = new Set(Array.isArray(e.input_schema?.required) ? e.input_schema.required : []);
    const name = String(e.capability || e.provider_tool_name);
    const allowed = e.disposition === "allowed";
    return {
      name,
      provider_name: String(e.provider_tool_name),
      allowed,
      mutates: e.mutates === true,
      state: !allowed ? "denied" : e.mutates ? "write" : "read",
      locked: !allowed && tradingLocked(e.provider_tool_name),
      used_by: AINVEST_USES.has(name) ? ["ainvest"] : [],
      read_only_hint: e.annotations?.readOnlyHint === true,
      description: String(e.description || ""),
      rationale: String(e.rationale || ""),
      arguments: Object.keys(props).sort().map((arg) => ({ name: arg, required: required.has(arg) })),
    };
  }).sort((a, b) => a.name.localeCompare(b.name));
  const count = (s) => tools.filter((t) => t.state === s).length;
  return {
    manifest_version: manifest.manifest_version,
    reviewed_at: manifest.reviewer?.reviewed_at ?? null,
    reviewer: manifest.reviewer?.name ?? null,
    observed_at: manifest.observed_at ?? null,
    full_manifest_digest: manifest.full_manifest_digest ?? null,
    counts: { total: tools.length, read: count("read"), write: count("write"), denied: count("denied"), locked: tools.filter((t) => t.locked).length },
    tools,
  };
}

// Mirrors `tool_review.validate_permission_change`, which is the authority.
// Mirrors PAIRED_TOOLS in scripts/tool_review.py.
export const PAIRED_TOOLS = [["get_limited_margin_upgrade_info", "get_option_level_upgrade_info"]];

export function validatePermissionChange(summary, signed) {
  const problems = [];
  const need = (ok, message) => ok || problems.push(message);
  if (signed?.kind !== PERMISSION_CHANGE_KIND) return ["this is not a permission change"];
  need(REVIEW_ID.test(signed.change_id || ""), "change id must be 16 hex characters");
  need(signed.base_manifest_digest === summary.full_manifest_digest, "the change was made against a different manifest; reload the page");
  const changes = signed.changes;
  if (!changes || typeof changes !== "object" || !Object.keys(changes).length) return [...problems, "the change names no tools"];
  const byName = new Map(summary.tools.map((t) => [t.name, t]));
  for (const [name, change] of Object.entries(changes)) {
    const at = `changes.${name}`;
    const tool = byName.get(name);
    if (!tool) { problems.push(`${at}: no such reviewed tool`); continue; }
    need(change?.disposition === "allowed" || change?.disposition === "denied", `${at}: choose allowed or denied`);
    need((change?.disposition === "allowed") !== tool.allowed, `${at}: the tool is already ${tool.allowed ? "allowed" : "denied"}`);
    need(typeof change?.rationale === "string" && change.rationale.trim().length >= MIN_RATIONALE, `${at}: write a rationale (at least ${MIN_RATIONALE} characters)`);
    if (change?.disposition === "allowed") need(!tool.locked, `${at}: trading-shaped tools cannot be allowed`);
  }
  const allowedAfter = (name) => (name in changes ? changes[name]?.disposition === "allowed" : byName.get(name)?.allowed);
  for (const [a, b] of PAIRED_TOOLS) {
    if (byName.has(a) && byName.has(b)) need(allowedAfter(a) === allowedAfter(b), `${a} and ${b} are reviewed as a pair: change both together`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// ainvest research live checks: the owner starts a budget-capped real-model
// run with a passkey. ainvest's workflow verifies the signature itself
// (scripts/research_run_approval.py), so these checks only keep junk out.

export const RESEARCH_KIND = "research_live_check";
export const RESEARCH_REPO = "likefudan/ainvest";
export const RESEARCH_WORKFLOW = "research-live-check.yml";
export const RESEARCH_APPROVAL_FORMAT = "ainvest-research-run/1";
export const RESEARCH_RESULT_FORMAT = "ainvest-research-result/1";
export const RESEARCH_MODES = ["wiring", "suite"];
const RESEARCH_MAX_AGE_MS = 15 * 60 * 1000;
const RESEARCH_MAX_SKEW_MS = 2 * 60 * 1000;

export function validateResearchRequest(signed, now = Date.now()) {
  const problems = [];
  const need = (ok, message) => ok || problems.push(message);
  if (!signed || typeof signed !== "object") return ["the request is not an object"];
  need(
    JSON.stringify(Object.keys(signed).sort()) === JSON.stringify(["issued_at", "kind", "mode", "repo", "request_id"]),
    "the request must have exactly kind, repo, request_id, mode and issued_at",
  );
  need(signed.kind === RESEARCH_KIND, "this is not a research check");
  need(signed.repo === RESEARCH_REPO, `the request must name ${RESEARCH_REPO}`);
  need(REVIEW_ID.test(signed.request_id || ""), "request id must be 16 hex characters");
  need(RESEARCH_MODES.includes(signed.mode), "mode must be wiring or suite");
  const issued = Date.parse(signed.issued_at);
  need(
    typeof signed.issued_at === "string" && /Z$/.test(signed.issued_at) && !Number.isNaN(issued),
    "issued_at must be a UTC ISO time ending in Z",
  );
  if (!Number.isNaN(issued)) {
    need(issued <= now + RESEARCH_MAX_SKEW_MS && now - issued <= RESEARCH_MAX_AGE_MS, "the request is stale; sign again");
  }
  return problems;
}

// Keep only what the page shows from the run's JSON summary.
export function validateResearchResult(body) {
  if (!body || body.format !== RESEARCH_RESULT_FORMAT) throw new Error("not a research result");
  if (typeof body.run_url !== "string" || !body.run_url.startsWith(`https://github.com/${RESEARCH_REPO}/actions/runs/`)) {
    throw new Error("run_url must be this repository's Actions run");
  }
  if (typeof body.outcome !== "string") throw new Error("outcome missing");
  if (!body.summary || typeof body.summary !== "object") throw new Error("summary missing");
  return { format: body.format, run_url: body.run_url, outcome: body.outcome, summary: body.summary };
}

// --- releases ----------------------------------------------------------------
// The owner signs "tag this commit of main as this version". The site only
// stores the request and asks GitHub to act; release-tag.yml verifies the
// signature again, and that the commit is on main and declares that version.
export const RELEASE_KIND = "release";
export const RELEASE_WORKFLOW = "release-tag.yml";
export const RELEASE_VERSION = /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/;
export const COMMIT_SHA = /^[0-9a-f]{40}$/;

export function validateReleaseRequest(signed, repo, now = Date.now()) {
  const problems = [];
  const need = (ok, message) => ok || problems.push(message);
  if (!signed || typeof signed !== "object") return ["the request is not an object"];
  need(
    JSON.stringify(Object.keys(signed).sort()) === JSON.stringify(["commit", "issued_at", "kind", "repo", "request_id", "version"]),
    "the request must have exactly kind, repo, request_id, version, commit and issued_at",
  );
  need(signed.kind === RELEASE_KIND, "this is not a release request");
  need(signed.repo === repo, "the request must name " + repo);
  need(REVIEW_ID.test(signed.request_id || ""), "request id must be 16 hex characters");
  need(typeof signed.version === "string" && RELEASE_VERSION.test(signed.version), "version must be X.Y.Z");
  need(typeof signed.commit === "string" && COMMIT_SHA.test(signed.commit), "commit must be a full 40-hex commit id");
  const issued = Date.parse(signed.issued_at);
  need(
    typeof signed.issued_at === "string" && /Z$/.test(signed.issued_at) && !Number.isNaN(issued),
    "issued_at must be a UTC ISO time ending in Z",
  );
  if (!Number.isNaN(issued)) {
    need(issued <= now + RESEARCH_MAX_SKEW_MS && now - issued <= RESEARCH_MAX_AGE_MS, "the request is stale; sign again");
  }
  return problems;
}

// The version a pyproject.toml declares, and the changelog section for it.
export function projectVersion(pyproject) {
  const match = /^version = "([0-9]+[.][0-9]+[.][0-9]+)"$/m.exec(String(pyproject));
  return match ? match[1] : null;
}

export function changelogSection(changelog, version) {
  const lines = String(changelog).split("\n");
  const start = lines.findIndex((line) => line.startsWith("## [" + version + "]"));
  if (start < 0) return null;
  let end = lines.findIndex((line, i) => i > start && line.startsWith("## ["));
  if (end < 0) end = lines.length;
  return lines.slice(start, end).join("\n").trim().slice(0, 20000);
}

// A recommended decision for every item of a review bundle, so the reviewer
// can read one table and accept it instead of writing 35 rationales. Shipped
// to the page as source text (see ui.js), so it must not use backticks,
// dollar-brace or backslashes. It recommends; it never decides: every row is
// editable, the passkey signs what the reviewer submits, and `tool_review.py
// apply` re-checks all of it. Every new tool is recommended denied
// (default-deny): opening one is a later, deliberate permission change.
export function recommendReview(bundle) {
  const sensitive = ["bank", "banking", "credit", "card", "transfer", "ach", "deposit", "withdraw", "wire"];
  const ainvestUses = ["get_accounts", "get_portfolio", "get_equity_positions", "get_equity_orders",
    "get_equity_quotes", "get_equity_price_book", "get_equity_historicals",
    "get_equity_fundamentals", "get_equity_tradability", "get_financials", "search"];
  const added = {};
  for (const tool of bundle.added || []) {
    let zh;
    let en;
    if (tool.category === "trading") {
      zh = "下单、取消或处理交易审批：按规则只能拒绝";
      en = "Order-shaped: it places, cancels or decides on trades. rh-mcp never exposes trading. Denied.";
    } else if (String(tool.name).toLowerCase().split("_").some((t) => sensitive.includes(t))) {
      zh = "银行或信用卡数据，很敏感，ainvest 用不到";
      en = "Reads banking or credit-card data: sensitive, and no consumer needs it. Default-deny.";
    } else if (tool.category !== "read") {
      zh = "会修改 Robinhood 账户里的内容，ainvest 不需要写操作";
      en = "Changes state in the Robinhood account; no consumer needs this write. Default-deny.";
    } else {
      zh = "只读，但 ainvest 目前用不到；以后需要可在工具页单独开放";
      en = "Read-only, but no consumer uses it today. Default-deny; open later by a signed permission change if needed.";
    }
    added[tool.name] = {
      capability: tool.name,
      disposition: "denied",
      mutates: Boolean(tool.suggested_mutates),
      reason_zh: zh,
      rationale: en,
    };
  }
  const changed = {};
  for (const change of bundle.changed || []) {
    if (!change.needs_review) continue;
    const risk = (change.risk || []).join(" ");
    const dangerous = ["ALLOWED_GAINED_ORDER_ARGUMENTS", "ALLOWED_READ_LOST_READ_ONLY_HINT", "ALLOWED_GAINED_DESTRUCTIVE_HINT"]
      .some((flag) => risk.includes(flag));
    const used = ainvestUses.includes(change.name);
    changed[change.name] = dangerous
      ? {
        action: "deny",
        reason_zh: "多了下单类参数或失去只读标记，建议改为拒绝" + (used ? "（ainvest 在用，会受影响）" : ""),
        rationale: "The provider added order-shaped arguments or dropped the read-only hint on an allowed tool. Denied until re-reviewed.",
      }
      : {
        action: "keep",
        reason_zh: "已允许的读取多了可选参数或输出字段，仍然只读" + (used ? "，ainvest 在用" : ""),
        rationale: "The provider widened inputs of an already-allowed read (new optional filters or relaxed requirements); still read-only, no order arguments. Kept allowed.",
      };
  }
  return { added, changed_allowed: changed };
}

// ---------------------------------------------------------------------------
// ainvest live orders (v1: the owner signs each order with a passkey)
//
// The Mac (ainvest) creates the request, publishes it here, and later fetches
// the decision. It verifies the assertion itself against its own copy of the
// request and its own passkey registry, so nothing here is authoritative:
// these checks only refuse junk early and keep the page honest.

export const LIVE_ORDER_FORMAT = "ainvest-live-order-approval/1";
export const LIVE_ORDER_ID = /^[0-9a-f]{16}$/;
const LIVE_NONCE = /^[0-9a-f]{64}$/;
const LIVE_DECIMAL = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,8})?$/;
const LIVE_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$/;
const LIVE_MAX_WINDOW_MS = 6 * 60 * 60 * 1000;
const LIVE_ORDER_FIELDS = [
  "symbol", "instrument_id", "side", "quantity", "order_type", "limit_price", "maximum_notional",
  "currency", "time_in_force", "strategy", "strategy_version", "proposal_expires_at",
];

// The exact object whose canonical JSON hash is the WebAuthn challenge.
// Mirrors `signed_payload` in ainvest's approval/passkey.py.
// Self-contained (the page gets a copy of its source): keep the literal.
export function liveOrderSigned(request, decision) {
  return { format: "ainvest-live-order-approval/1", request, decision };
}

export function validateLiveOrderRequest(request, { rpId, origin, now = Date.now() }) {
  const problems = [];
  const need = (ok, message) => ok || problems.push(message);
  if (!request || typeof request !== "object" || Array.isArray(request)) return ["request must be an object"];
  need(request.kind === "live_order", "kind must be live_order");
  need(LIVE_ORDER_ID.test(request.request_id ?? ""), "request_id must be 16 hex characters");
  need(LIVE_NONCE.test(request.nonce ?? ""), "nonce must be 64 hex characters");
  need(/^sha256:[0-9a-f]{64}$/.test(request.order_hash ?? ""), "order_hash must be sha256:<hex>");
  need(typeof request.proposal_id === "string" && request.proposal_id.length <= 160, "proposal_id is required");
  need(request.approval_method === "webauthn" && request.approval_scope === "live", "only webauthn+live requests");
  need(request.rp_id === rpId && request.origin === origin, "request was made for a different site");
  const issued = LIVE_TIME.test(request.issued_at ?? "") ? Date.parse(request.issued_at) : NaN;
  const expires = LIVE_TIME.test(request.expires_at ?? "") ? Date.parse(request.expires_at) : NaN;
  need(Number.isFinite(issued) && Number.isFinite(expires), "issued_at and expires_at must be UTC timestamps");
  if (Number.isFinite(issued) && Number.isFinite(expires)) {
    need(expires > issued && expires - issued <= LIVE_MAX_WINDOW_MS, "approval window must be 0-6 hours");
    need(expires > now, "request has already expired");
    need(issued <= now + 5 * 60 * 1000, "request is issued in the future");
  }
  const order = request.order;
  if (!order || typeof order !== "object" || Array.isArray(order)) {
    problems.push("order must be an object");
  } else {
    need(JSON.stringify(Object.keys(order).sort()) === JSON.stringify([...LIVE_ORDER_FIELDS].sort()), "order has unexpected fields");
    for (const key of LIVE_ORDER_FIELDS) need(typeof order[key] === "string" && order[key].length <= 128, `order.${key} must be a string`);
    need(order.side === "BUY" || order.side === "SELL", "order.side must be BUY or SELL");
    need(order.order_type === "LIMIT" && order.time_in_force === "DAY", "only DAY LIMIT orders");
    for (const key of ["quantity", "limit_price", "maximum_notional"]) need(LIVE_DECIMAL.test(order[key] ?? ""), `order.${key} must be a decimal string`);
  }
  const context = request.context ?? {};
  need(context && typeof context === "object" && !Array.isArray(context), "context must be an object");
  if (context && typeof context === "object") {
    for (const [k, v] of Object.entries(context)) need(typeof v === "string" && v.length <= 2000 && /^[a-z_]{1,40}$/.test(k), `context.${k} is not short text`);
  }
  const allowed = new Set(["kind", "request_id", "nonce", "proposal_id", "order_hash", "approval_method", "approval_scope", "rp_id", "origin", "issued_at", "expires_at", "order", "context"]);
  need(Object.keys(request).every((k) => allowed.has(k)), "request has unexpected fields");
  try { canonicalJson(request); } catch (error) { problems.push(error.message); }
  return problems;
}
