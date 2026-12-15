import test from "node:test";
import assert from "node:assert/strict";
import { handle } from "../src/worker.js";
import { liveOrderSigned, verifyAssertion } from "../src/lib.js";
import { ORIGIN, RP_ID, bundle, goodSigned, makePasskey, sign } from "./helpers.js";

const ID = "0123456789abcdef";

class MemoryBucket {
  constructor() { this.objects = new Map(); }
  async get(key) {
    if (!this.objects.has(key)) return null;
    const text = this.objects.get(key);
    return { json: async () => JSON.parse(text) };
  }
  async put(key, value) { this.objects.set(key, value); }
  async list({ prefix }) {
    const ids = new Set([...this.objects.keys()].filter((k) => k.startsWith(prefix)).map((k) => k.split("/")[1]));
    return { delimitedPrefixes: [...ids].map((id) => `reviews/${id}/`) };
  }
}

async function setup() {
  const passkey = await makePasskey();
  const env = {
    REVIEWS: new MemoryBucket(),
    UPLOAD_TOKEN: "upload-secret",
    CI_TOKEN: "ci-secret",
    RP_ID,
    ORIGIN,
    REVIEWER_PASSKEYS: JSON.stringify({ passkeys: [passkey.entry] }),
    ACCESS_TEAM_DOMAIN: "team.cloudflareaccess.com",
    ACCESS_AUD: "aud",
    ALLOWED_EMAILS: "owner@example.com",
  };
  const dispatched = [];
  const deps = {
    // Access verification is exercised against a real RS256 token below;
    // here a reviewer is allowed whenever the test header is present.
    fetchCerts: async () => ({ keys: [] }),
    dispatch: async (_env, id) => { dispatched.push(id); return { ok: true }; },
  };
  return { env, deps, passkey, dispatched };
}

const req = (path, { method = "GET", body, headers = {} } = {}) =>
  new Request("https://trading.llmat.dev" + path, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: { "Content-Type": "application/json", ...headers },
  });

async function signedAccessToken(email = "owner@example.com") {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  );
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1" };
  const enc = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const head = enc({ alg: "RS256", kid: "k1" });
  const body = enc({ iss: "https://team.cloudflareaccess.com", aud: ["aud"], email, exp: Math.floor(Date.now() / 1000) + 600 });
  const sig = Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(`${head}.${body}`))).toString("base64url");
  return { token: `${head}.${body}.${sig}`, certs: { keys: [jwk] } };
}

test("the whole flow: upload, review, sign, dispatch, CI fetch", async () => {
  const { env, deps, passkey, dispatched } = await setup();
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const reviewer = { "Cf-Access-Jwt-Assertion": access.token };

  assert.equal((await handle(req("/api/upload", { method: "POST", body: { review_id: ID, bundle: bundle(), candidate: { candidate: true } } }), env, deps)).status, 401);
  const up = await handle(req("/api/upload", { method: "POST", headers: { Authorization: "Bearer upload-secret" }, body: { review_id: ID, bundle: bundle(), candidate: { candidate: true, tools: [] } } }), env, deps);
  assert.equal(up.status, 201);

  assert.equal((await handle(req("/api/reviews"), env, deps)).status, 403, "no Access token");
  const list = await (await handle(req("/api/reviews", { headers: reviewer }), env, deps)).json();
  assert.equal(list.reviews[0].id, ID);

  const page = await handle(req("/", { headers: reviewer }), env, deps);
  assert.match(page.headers.get("Content-Security-Policy"), /script-src 'self'/);

  const signed = goodSigned(ID);
  const crossSite = await handle(req(`/api/reviews/${ID}/approve`, { method: "POST", headers: { ...reviewer, Origin: "https://evil.example" }, body: { signed } }), env, deps);
  assert.equal(crossSite.status, 403);

  const tampered = structuredClone(signed);
  tampered.decisions.added.place_bond_order.disposition = "allowed";
  const refused = await handle(req(`/api/reviews/${ID}/approve`, { method: "POST", headers: { ...reviewer, Origin: ORIGIN }, body: { signed: tampered, assertion: await sign(passkey, tampered) } }), env, deps);
  assert.equal(refused.status, 422);

  const ok = await handle(req(`/api/reviews/${ID}/approve`, { method: "POST", headers: { ...reviewer, Origin: ORIGIN }, body: { signed, assertion: await sign(passkey, signed) } }), env, deps);
  assert.equal(ok.status, 200);
  assert.deepEqual(dispatched, [ID]);

  const again = await handle(req(`/api/reviews/${ID}/approve`, { method: "POST", headers: { ...reviewer, Origin: ORIGIN }, body: { signed, assertion: await sign(passkey, signed) } }), env, deps);
  assert.equal(again.status, 409);
  const reupload = await handle(req("/api/upload", { method: "POST", headers: { Authorization: "Bearer upload-secret" }, body: { review_id: ID, bundle: bundle(), candidate: { candidate: true } } }), env, deps);
  assert.equal(reupload.status, 409, "a decided review cannot be replaced");

  assert.equal((await handle(req(`/api/ci/reviews/${ID}/approval`), env, deps)).status, 401);
  const approval = await (await handle(req(`/api/ci/reviews/${ID}/approval`, { headers: { Authorization: "Bearer ci-secret" } }), env, deps)).json();
  assert.equal(approval.format, "rh-mcp-review-approval/1");
});

test("Access rejects a token for another account", async () => {
  const { env, deps } = await setup();
  const access = await signedAccessToken("someone@example.com");
  deps.fetchCerts = async () => access.certs;
  const res = await handle(req("/api/reviews", { headers: { "Cf-Access-Jwt-Assertion": access.token } }), env, deps);
  assert.equal(res.status, 403);
});

test("the upload token cannot read or approve", async () => {
  const { env, deps } = await setup();
  const res = await handle(req("/api/reviews", { headers: { Authorization: "Bearer upload-secret" } }), env, deps);
  assert.equal(res.status, 403);
  const ci = await handle(req(`/api/ci/reviews/${ID}/approval`, { headers: { Authorization: "Bearer upload-secret" } }), env, deps);
  assert.equal(ci.status, 401);
});

async function githubOidcToken(claims = {}) {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  );
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "gh1" };
  const enc = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const head = enc({ alg: "RS256", kid: "gh1" });
  const repositoryIds = { "likefudan/rh-mcp": "1316938915", "likefudan/ainvest": "1310896837" };
  const body = enc({
    iss: "https://token.actions.githubusercontent.com",
    aud: ORIGIN,
    repository: "likefudan/rh-mcp",
    repository_id: repositoryIds[claims.repository ?? "likefudan/rh-mcp"] ?? "1",
    repository_owner_id: "14082835",
    ref: "refs/heads/main",
    event_name: "workflow_dispatch",
    job_workflow_ref: "likefudan/rh-mcp/.github/workflows/manifest-refresh.yml@refs/heads/main",
    runner_environment: "github-hosted",
    exp: Math.floor(Date.now() / 1000) + 300,
    ...claims,
  });
  const sig = Buffer.from(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(`${head}.${body}`))).toString("base64url");
  return { token: `${head}.${body}.${sig}`, certs: { keys: [jwk] } };
}

test("GitHub OIDC replaces the shared tokens, for the named workflow on main only", async () => {
  const { env, deps } = await setup();
  delete env.UPLOAD_TOKEN;
  delete env.CI_TOKEN;
  env.GITHUB_REPO = "likefudan/rh-mcp";
  const upload = (token) => handle(req("/api/upload", { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: { review_id: ID, bundle: bundle(), candidate: { candidate: true } } }), env, deps);
  const use = async (claims) => { const t = await githubOidcToken(claims); deps.fetchCerts = async () => t.certs; return t.token; };

  assert.equal((await upload(await use({ runner_environment: "self-hosted" }))).status, 401, "no self-hosted runner is trusted");
  assert.equal((await upload(await use({ ref: "refs/heads/feature" }))).status, 401, "must be main");
  assert.equal((await upload(await use({ repository: "someone/rh-mcp" }))).status, 401, "must be this repo");
  assert.equal((await upload(await use({ repository_id: "999" }))).status, 401, "a re-registered repository name is another repository");
  assert.equal((await upload(await use({ repository_owner_id: "999" }))).status, 401, "must be this owner");
  assert.equal((await upload(await use({ aud: "https://other.example" }))).status, 401, "must be for this site");
  assert.equal((await upload(await use({ job_workflow_ref: "likefudan/rh-mcp/.github/workflows/other.yml@refs/heads/main" }))).status, 401);
  assert.equal((await upload(await use({ exp: 1 }))).status, 401, "expired");
  assert.equal((await upload(await use({}))).status, 201);

  const ci = (token) => handle(req(`/api/ci/reviews/${ID}/candidate`, { headers: { Authorization: `Bearer ${token}` } }), env, deps);
  assert.equal((await ci(await use({}))).status, 401, "the upload workflow cannot read");
  const applyRef = "likefudan/rh-mcp/.github/workflows/manifest-review-apply.yml@refs/heads/main";
  assert.equal((await ci(await use({ job_workflow_ref: applyRef, runner_environment: "self-hosted" }))).status, 401, "no self-hosted runner is trusted");
  assert.equal((await ci(await use({ job_workflow_ref: applyRef }))).status, 200);
  const reviewer = await handle(req("/api/reviews", { headers: { Authorization: `Bearer ${await use({ job_workflow_ref: applyRef })}` } }), env, deps);
  assert.equal(reviewer.status, 403, "an Actions token is not a reviewer");
});

test("the gateway overview is behind Access and summarizes the reviewed manifest", async () => {
  const { env, deps } = await setup();
  const fs = await import("node:fs");
  const manifest = JSON.parse(fs.readFileSync(new URL("../../src/rh_mcp/manifests/read-manifest.json", import.meta.url)));
  deps.fetchManifest = async () => manifest;
  assert.equal((await handle(req("/api/gateway"), env, deps)).status, 403, "no Access token");
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const res = await handle(req("/api/gateway", { headers: { "Cf-Access-Jwt-Assertion": access.token } }), env, deps);
  assert.equal(res.status, 200);
  const g = await res.json();
  const entries = manifest.entries;
  assert.equal(g.counts.total, entries.length);
  assert.equal(g.counts.read, entries.filter((e) => e.disposition === "allowed" && !e.mutates).length);
  assert.equal(g.counts.write, entries.filter((e) => e.disposition === "allowed" && e.mutates).length);
  assert.equal(g.counts.denied, entries.filter((e) => e.disposition !== "allowed").length);
  for (const t of g.tools.filter((t) => /order/.test(t.name) && /^(place|cancel|replace)_/.test(t.name))) {
    assert.equal(t.state, "denied", `${t.name} must show as not exposed`);
  }
  assert.ok(!("input_schema" in g.tools[0]), "schemas are reduced to argument names");

  deps.fetchManifest = async () => { throw new Error("down"); };
  const down = await handle(req("/api/gateway", { headers: { "Cf-Access-Jwt-Assertion": access.token } }), env, deps);
  assert.equal(down.status, 502);
});

test("the page script parses", async () => {
  const { APP_JS } = await import("../src/ui.js");
  const { writeFileSync, mkdtempSync } = await import("node:fs");
  const { execFileSync } = await import("node:child_process");
  const dir = mkdtempSync((await import("node:os")).tmpdir() + "/app-");
  writeFileSync(dir + "/app.mjs", APP_JS);
  execFileSync(process.execPath, ["--check", dir + "/app.mjs"]);
});

test("a passkey-signed permission change is stored and dispatches the permission workflow", async () => {
  const { env, deps, passkey } = await setup();
  env.GITHUB_REPO = "likefudan/rh-mcp";
  const fs = await import("node:fs");
  const manifest = JSON.parse(fs.readFileSync(new URL("../../src/rh_mcp/manifests/read-manifest.json", import.meta.url)));
  deps.fetchManifest = async () => manifest;
  const calls = [];
  deps.dispatch = async (_env, id, workflow, inputs) => { calls.push({ id, workflow, inputs }); return { ok: true }; };
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const h = { "Cf-Access-Jwt-Assertion": access.token, Origin: ORIGIN };
  const CH = "fedcba9876543210";
  const signed = {
    kind: "permission_change",
    change_id: CH,
    base_manifest_digest: manifest.full_manifest_digest,
    changes: { get_equity_quotes: { disposition: "denied", rationale: "No consumer reads quotes here now." } },
  };
  const post = async (s, assertion) => handle(req("/api/changes", { method: "POST", headers: h, body: { signed: s, assertion } }), env, deps);

  const order = structuredClone(signed);
  order.changes = { place_equity_order: { disposition: "allowed", rationale: "x".repeat(30) } };
  assert.equal((await post(order, await sign(passkey, order))).status, 422, "trading tools stay locked");
  const stale = { ...signed, base_manifest_digest: "sha256:" + "0".repeat(64) };
  assert.equal((await post(stale, await sign(passkey, stale))).status, 422);
  const forged = await sign(passkey, { ...signed, changes: {} });
  assert.equal((await post(signed, forged)).status, 403, "signature must cover the change");

  const ok = await post(signed, await sign(passkey, signed));
  assert.equal(ok.status, 200);
  assert.deepEqual(calls, [{ id: CH, workflow: "manifest-permission-apply.yml", inputs: { change_id: CH } }]);
  assert.equal((await post(signed, await sign(passkey, signed))).status, 409, "an id is used once");

  const list = await (await handle(req("/api/changes", { headers: h }), env, deps)).json();
  assert.equal(list.changes[0].changes.get_equity_quotes, "denied");

  const applyRef = "likefudan/rh-mcp/.github/workflows/manifest-permission-apply.yml@refs/heads/main";
  const t = await githubOidcToken({ job_workflow_ref: applyRef, runner_environment: "github-hosted" });
  deps.fetchCerts = async () => t.certs;
  const ci = await handle(req(`/api/ci/changes/${CH}/approval`, { headers: { Authorization: `Bearer ${t.token}` } }), env, deps);
  assert.equal(ci.status, 200);
  assert.equal((await ci.json()).signed.change_id, CH);
  const wrong = await githubOidcToken({ job_workflow_ref: "likefudan/rh-mcp/.github/workflows/manifest-review-apply.yml@refs/heads/main" });
  deps.fetchCerts = async () => wrong.certs;
  assert.equal((await handle(req(`/api/ci/changes/${CH}/approval`, { headers: { Authorization: `Bearer ${wrong.token}` } }), env, deps)).status, 401);
});

test("a passkey-signed research check dispatches ainvest and takes its result back over OIDC", async () => {
  const { env, deps, passkey } = await setup();
  env.GITHUB_REPO = "likefudan/rh-mcp";
  const calls = [];
  deps.dispatch = async (_env, id, workflow, inputs, repo) => { calls.push({ id, workflow, inputs, repo }); return { ok: true }; };
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const h = { "Cf-Access-Jwt-Assertion": access.token, Origin: ORIGIN };
  const RQ = "00112233445566ff";
  const signed = {
    kind: "research_live_check",
    repo: "likefudan/ainvest",
    request_id: RQ,
    mode: "wiring",
    issued_at: new Date().toISOString(),
  };
  const post = async (s, assertion) => handle(req("/api/research/runs", { method: "POST", headers: h, body: { signed: s, assertion } }), env, deps);

  const old = { ...signed, issued_at: new Date(Date.now() - 20 * 60 * 1000).toISOString() };
  assert.equal((await post(old, await sign(passkey, old))).status, 422, "stale requests are refused");
  const wide = { ...signed, mode: "everything" };
  assert.equal((await post(wide, await sign(passkey, wide))).status, 422);
  const extra = { ...signed, budget: 100 };
  assert.equal((await post(extra, await sign(passkey, extra))).status, 422);
  assert.equal((await post(signed, await sign(passkey, { ...signed, mode: "suite" }))).status, 403, "signature must cover the request");

  const ok = await post(signed, await sign(passkey, signed));
  assert.equal(ok.status, 200);
  assert.deepEqual(calls, [{ id: RQ, workflow: "research-live-check.yml", inputs: { request_id: RQ, mode: "wiring" }, repo: "likefudan/ainvest" }]);
  assert.equal((await post(signed, await sign(passkey, signed))).status, 409, "an id is used once");

  const ref = "likefudan/ainvest/.github/workflows/research-live-check.yml@refs/heads/main";
  const as = async (claims) => { const t = await githubOidcToken({ repository: "likefudan/ainvest", job_workflow_ref: ref, runner_environment: "github-hosted", ...claims }); deps.fetchCerts = async () => t.certs; return { Authorization: `Bearer ${t.token}` }; };

  assert.equal((await handle(req(`/api/research-runs/${RQ}/approval`), env, deps)).status, 401);
  assert.equal((await handle(req(`/api/research-runs/${RQ}/approval`, { headers: await as({ repository: "likefudan/rh-mcp", job_workflow_ref: "likefudan/rh-mcp/.github/workflows/research-live-check.yml@refs/heads/main" }) }), env, deps)).status, 401, "rh-mcp workflows cannot read it");
  const approval = await handle(req(`/api/research-runs/${RQ}/approval`, { headers: await as({}) }), env, deps);
  assert.equal(approval.status, 200);
  const body = await approval.json();
  assert.equal(body.format, "ainvest-research-run/1");
  assert.deepEqual(body.signed, signed);
  assert.deepEqual(Object.keys(body.assertion).sort(), ["authenticator_data", "client_data_json", "credential_id", "signature"]);

  const result = {
    format: "ainvest-research-result/1",
    run_url: "https://github.com/likefudan/ainvest/actions/runs/123",
    outcome: "success",
    summary: { status: "passed", mode: "wiring", total_cost_usd: "0.12", cases: [{ case_id: "c1", status: "ok", passed: true, cost_usd: "0.12" }] },
  };
  const postResult = async (value, headers) => handle(req(`/api/research-runs/${RQ}/result`, { method: "POST", headers, body: value }), env, deps);
  assert.equal((await postResult(result, {})).status, 401);
  assert.equal((await postResult({ ...result, run_url: "https://evil.example/x" }, await as({}))).status, 400);
  assert.equal((await postResult({ ...result, summary: { pad: "x".repeat(1100 * 1024) } }, await as({}))).status, 400, "1 MB cap");
  assert.equal((await handle(req(`/api/research/runs/${RQ}/dispatch`, { method: "POST", headers: h }), env, deps)).status, 403, "re-dispatch is the reviewer's, not the workflow's");
  deps.fetchCerts = async () => access.certs;
  assert.equal((await handle(req(`/api/research/runs/${RQ}/dispatch`, { method: "POST", headers: h }), env, deps)).status, 409, "one approval starts one paid run");
  assert.equal(calls.length, 1);
  assert.equal((await postResult(result, await as({}))).status, 201);
  assert.equal((await postResult({ ...result, outcome: "failure" }, await as({}))).status, 409, "a result is written once");

  deps.fetchCerts = async () => access.certs;
  const list = await (await handle(req("/api/research/runs", { headers: h }), env, deps)).json();
  assert.equal(list.runs[0].id, RQ);
  assert.equal(list.runs[0].state, "finished");
  assert.equal(list.runs[0].result.summary.total_cost_usd, "0.12");
  assert.equal((await handle(req(`/api/research/runs/${RQ}/dispatch`, { method: "POST", headers: h }), env, deps)).status, 409, "a finished run is not re-dispatched");
});

test("the page script runs the shared helpers without a bundler's __name helper", async () => {
  // Wrangler bundles with esbuild keepNames; a named inner function in a
  // shared helper then reaches the page as __name(...), which must resolve.
  const { APP_JS } = await import("../src/ui.js");
  assert.ok(APP_JS.startsWith("var __name = (fn) => fn;"));
});

test("a passkey-signed release request dispatches release-tag.yml once, for the head of main only", async () => {
  const { env, deps, passkey } = await setup();
  env.GITHUB_REPO = "likefudan/rh-mcp";
  const calls = [];
  deps.dispatch = async (_env, id, workflow, inputs, repo) => { calls.push({ id, workflow, inputs, repo }); return { ok: true }; };
  const state = { repo: "likefudan/rh-mcp", commit: "a".repeat(40), version: "0.6.0", tag_exists: false, notes: "## [0.6.0]" };
  deps.fetchReleaseState = async () => state;
  const access = await signedAccessToken();
  const reviewerCerts = async () => access.certs;
  deps.fetchCerts = reviewerCerts;
  const h = { "Cf-Access-Jwt-Assertion": access.token, Origin: ORIGIN };
  const RQ = "0011223344556677";
  const signed = { kind: "release", repo: "likefudan/rh-mcp", request_id: RQ, version: "0.6.0", commit: "a".repeat(40), issued_at: new Date().toISOString() };
  const post = async (s, assertion) => handle(req("/api/releases", { method: "POST", headers: h, body: { signed: s, assertion } }), env, deps);

  assert.deepEqual(await (await handle(req("/api/release", { headers: h }), env, deps)).json(), state);
  const old = { ...signed, issued_at: new Date(Date.now() - 20 * 60 * 1000).toISOString() };
  assert.equal((await post(old, await sign(passkey, old))).status, 422, "stale requests are refused");
  for (const bad of [{ ...signed, repo: "likefudan/ainvest" }, { ...signed, version: "v0.6.0" }, { ...signed, commit: "main" }, { ...signed, force: true }]) {
    assert.equal((await post(bad, await sign(passkey, bad))).status, 422);
  }
  const moved = { ...signed, commit: "b".repeat(40) };
  assert.equal((await post(moved, await sign(passkey, moved))).status, 409, "only the head of main is offered");
  const other = { ...signed, version: "9.9.9" };
  assert.equal((await post(other, await sign(passkey, other))).status, 409, "the version is the one main declares");
  assert.equal((await post(signed, await sign(passkey, other))).status, 403, "signature must cover the request");
  assert.equal(calls.length, 0);

  state.tag_exists = true;
  assert.equal((await post(signed, await sign(passkey, signed))).status, 409, "a released version is not released again");
  state.tag_exists = false;

  const ok = await post(signed, await sign(passkey, signed));
  assert.equal(ok.status, 200);
  assert.deepEqual(calls, [{ id: RQ, workflow: "release-tag.yml", inputs: { request_id: RQ }, repo: undefined }]);
  assert.equal((await post(signed, await sign(passkey, signed))).status, 409, "an id is used once");
  assert.equal((await handle(req(`/api/releases/${RQ}/dispatch`, { method: "POST", headers: h }), env, deps)).status, 409, "one signature starts one run");
  const list = await (await handle(req("/api/releases", { headers: h }), env, deps)).json();
  assert.equal(list.releases[0].version, "0.6.0");
  assert.equal(list.releases[0].state, "dispatched");

  // Only release-tag.yml on main, on a GitHub-hosted runner, may read the request.
  const ref = "likefudan/rh-mcp/.github/workflows/release-tag.yml@refs/heads/main";
  const as = async (claims) => { const t = await githubOidcToken({ job_workflow_ref: ref, runner_environment: "github-hosted", ...claims }); deps.fetchCerts = async () => t.certs; return { Authorization: `Bearer ${t.token}` }; };
  assert.equal((await handle(req(`/api/ci/releases/${RQ}/approval`), env, deps)).status, 401);
  assert.equal((await handle(req(`/api/ci/releases/${RQ}/approval`, { headers: { Authorization: "Bearer ci-secret" } }), env, deps)).status, 401, "no shared token opens it");
  assert.equal((await handle(req(`/api/ci/releases/${RQ}/approval`, { headers: await as({ job_workflow_ref: "likefudan/rh-mcp/.github/workflows/manifest-review-apply.yml@refs/heads/main" }) }), env, deps)).status, 401);
  assert.equal((await handle(req(`/api/ci/releases/${RQ}/approval`, { headers: await as({ job_workflow_ref: ref.replace("main", "feature") }) }), env, deps)).status, 401);
  const approval = await handle(req(`/api/ci/releases/${RQ}/approval`, { headers: await as({}) }), env, deps);
  assert.equal(approval.status, 200);
  const body = await approval.json();
  assert.equal(body.format, "rh-mcp-review-approval/1");
  assert.deepEqual(body.signed, signed);

  // A dispatch GitHub refused can be retried without signing again.
  deps.fetchCerts = reviewerCerts;
  deps.dispatch = async () => ({ ok: false, error: "GitHub answered 500" });
  const second = { ...signed, request_id: "8899aabbccddeeff" };
  assert.equal((await post(second, await sign(passkey, second))).status, 202);
  deps.dispatch = async () => ({ ok: true });
  assert.equal((await handle(req("/api/releases/8899aabbccddeeff/dispatch", { method: "POST", headers: h }), env, deps)).status, 200);
});

// ---------------------------------------------------------------- live orders

function liveRequest(id = "a1b2c3d4e5f60718", { expiresInMs = 30 * 60 * 1000 } = {}) {
  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString().replace(/Z$/, "000Z").replace(/\.(\d{3})000Z$/, ".$1000Z");
  return {
    kind: "live_order",
    request_id: id,
    nonce: "ab".repeat(32),
    proposal_id: "ordp_01HZYLIVE00001",
    order_hash: "sha256:" + "d".repeat(64),
    approval_method: "webauthn",
    approval_scope: "live",
    rp_id: RP_ID,
    origin: ORIGIN,
    issued_at: iso(now - 1000),
    expires_at: iso(now + expiresInMs),
    order: {
      symbol: "AAPL", instrument_id: "rh_inst_aapl_xnas", side: "BUY", quantity: "1",
      order_type: "LIMIT", limit_price: "214.5", maximum_notional: "214.5", currency: "USD",
      time_in_force: "DAY", strategy: "sma_crossover", strategy_version: "1.2.0",
      proposal_expires_at: iso(now + 60 * 60 * 1000),
    },
    context: { research: "SMA 20 crossed above SMA 50" },
  };
}

test("live orders: the Mac publishes, the owner signs, the Mac reads the decision", async () => {
  const { env, deps, passkey } = await setup();
  env.LIVE_ORDER_TOKEN = "live-secret";
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const owner = { "Cf-Access-Jwt-Assertion": access.token, Origin: ORIGIN };
  const mac = { Authorization: "Bearer live-secret" };
  const order = liveRequest();
  const id = order.request_id;

  assert.equal((await handle(req("/api/mac/live-orders", { method: "POST", body: { request: order } }), env, deps)).status, 401);
  assert.equal((await handle(req("/api/mac/live-orders", { method: "POST", headers: { Authorization: "Bearer nope" }, body: { request: order } }), env, deps)).status, 401);
  const published = await handle(req("/api/mac/live-orders", { method: "POST", headers: mac, body: { request: order } }), env, deps);
  assert.equal(published.status, 201);
  assert.equal((await handle(req("/api/mac/live-orders", { method: "POST", headers: mac, body: { request: order } }), env, deps)).status, 409, "an id is used once");
  assert.equal((await handle(req(`/api/mac/live-orders/${id}/decision`, { headers: mac }), env, deps)).status, 404, "no decision yet");

  // The Mac token cannot read the owner's pages or decide.
  assert.equal((await handle(req("/api/live-orders", { headers: mac }), env, deps)).status, 403);
  assert.equal((await handle(req(`/api/live-orders/${id}/decide`, { method: "POST", headers: { ...mac, Origin: ORIGIN }, body: { decision: "approve" } }), env, deps)).status, 403);

  const list = await (await handle(req("/api/live-orders", { headers: owner }), env, deps)).json();
  assert.equal(list.orders[0].id, id);
  assert.equal(list.orders[0].state, "pending");
  const page = await (await handle(req(`/api/live-orders/${id}`, { headers: owner }), env, deps)).json();
  assert.deepEqual(page.request, order);

  const decide = (body) => handle(req(`/api/live-orders/${id}/decide`, { method: "POST", headers: owner, body }), env, deps);
  // A signature over a different decision, or over a changed order, is refused.
  assert.equal((await decide({ decision: "approve", assertion: await sign(passkey, liveOrderSigned(order, "reject")) })).status, 403);
  const changed = { ...order, order: { ...order.order, quantity: "100" } };
  assert.equal((await decide({ decision: "approve", assertion: await sign(passkey, liveOrderSigned(changed, "approve")) })).status, 403);
  assert.equal((await decide({ decision: "approve", assertion: await sign(passkey, liveOrderSigned(order, "approve"), { flags: 0x01 }) })).status, 403, "user verification required");
  assert.equal((await decide({ decision: "maybe" })).status, 422);

  const ok = await decide({ decision: "approve", assertion: await sign(passkey, liveOrderSigned(order, "approve")) });
  assert.equal(ok.status, 200);
  assert.equal((await decide({ decision: "reject", assertion: await sign(passkey, liveOrderSigned(order, "reject")) })).status, 409, "decided once");

  const decision = await (await handle(req(`/api/mac/live-orders/${id}/decision`, { headers: mac }), env, deps)).json();
  assert.equal(decision.format, "ainvest-live-order-approval/1");
  assert.equal(decision.decision, "approve");
  assert.deepEqual(decision.request, order);
  // The stored assertion verifies against exactly the request the Mac issued.
  assert.equal((await verifyAssertion(liveOrderSigned(order, "approve"), decision.assertion, { rp_id: RP_ID, origin: ORIGIN, passkeys: [passkey.entry] })).name, passkey.entry.name);
});

test("live orders: malformed or expired requests are refused, and expired orders cannot be approved", async () => {
  const { env, deps, passkey } = await setup();
  env.LIVE_ORDER_TOKEN = "live-secret";
  const mac = { Authorization: "Bearer live-secret" };
  const publish = (request) => handle(req("/api/mac/live-orders", { method: "POST", headers: mac, body: { request } }), env, deps);
  const bad = [
    { ...liveRequest(), approval_scope: "paper" },
    { ...liveRequest(), rp_id: "evil.example" },
    { ...liveRequest(), order: { ...liveRequest().order, order_type: "MARKET" } },
    { ...liveRequest(), order: { ...liveRequest().order, quantity: 1 } },
    { ...liveRequest(), extra: "x" },
    liveRequest("a1b2c3d4e5f60718", { expiresInMs: -1000 }),
    liveRequest("a1b2c3d4e5f60718", { expiresInMs: 7 * 60 * 60 * 1000 }),
  ];
  for (const request of bad) assert.equal((await publish(request)).status, 422, JSON.stringify(request).slice(0, 80));

  const order = liveRequest("0f0f0f0f0f0f0f0f");
  assert.equal((await publish(order)).status, 201);
  // Simulate the clock passing the expiry.
  const stored = JSON.parse(env.REVIEWS.objects.get(`live-orders/${order.request_id}/request.json`));
  stored.expires_at = "2000-01-01T00:00:00.000000Z";
  env.REVIEWS.objects.set(`live-orders/${order.request_id}/request.json`, JSON.stringify(stored));
  const access = await signedAccessToken();
  deps.fetchCerts = async () => access.certs;
  const owner = { "Cf-Access-Jwt-Assertion": access.token, Origin: ORIGIN };
  const r = await handle(req(`/api/live-orders/${order.request_id}/decide`, { method: "POST", headers: owner, body: { decision: "approve", assertion: await sign(passkey, liveOrderSigned(stored, "approve")) } }), env, deps);
  assert.equal(r.status, 409);
});
