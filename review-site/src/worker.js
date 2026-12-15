// trading.llmat.dev — web review of Robinhood tool-surface changes.
//
// Trust model, in one place:
//   * Pages and reviewer APIs   — Cloudflare Access (email login), re-verified
//                                 here from the Access JWT.
//   * POST /api/upload          — GitHub OIDC token of manifest-refresh.yml on
//                                 main. Can only add a pending review; cannot
//                                 read or approve.
//   * GET  /api/ci/...          — GitHub OIDC token of the matching apply
//                                 workflow on main. Read-only.
//   * /api/research-runs/...    — GitHub OIDC token of ainvest's
//                                 research-live-check.yml on main.
//     Access lets those three path prefixes through; the OIDC token is their
//     only credential, and it must come from a GitHub-hosted runner.
//   * /api/mac/live-orders...  — bearer LIVE_ORDER_TOKEN of ainvest on the Mac.
//                                 Publishes a live-order request, reads the
//                                 decision. Cannot approve; the Mac verifies
//                                 the passkey signature itself.
//   * Approving, changing permissions, starting a research check, asking for
//     a release — Access *and* a WebAuthn signature by a registered passkey
//     over the exact payload.
// The site never edits the manifest. It stores the signed approval and asks
// GitHub Actions to verify it again against the public keys in the repository.

import { APP_JS, INDEX_HTML, REGISTER_JS } from "./ui.js";
import {
  BUNDLE_FORMAT,
  APPROVAL_FORMAT,
  REVIEW_ID,
  timingSafeEqual,
  validateDecisions,
  verifyAccessJwt,
  verifyAssertion,
  verifyGithubOidc,
  gatewaySummary,
  validatePermissionChange,
  RESEARCH_APPROVAL_FORMAT,
  RESEARCH_REPO,
  RESEARCH_WORKFLOW,
  validateResearchRequest,
  validateResearchResult,
  RELEASE_WORKFLOW,
  changelogSection,
  projectVersion,
  validateReleaseRequest,
  LIVE_ORDER_FORMAT,
  liveOrderSigned,
  validateLiveOrderRequest,
} from "./lib.js";

const MAX_UPLOAD = 8 * 1024 * 1024;
const MAX_APPROVAL = 256 * 1024;
// Room for every case report (ResearchPacket JSON); stored privately in R2, behind Access.
const MAX_RESEARCH_RESULT = 1024 * 1024;

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
};

function respond(body, status = 200, type = "application/json; charset=utf-8") {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  return new Response(text, { status, headers: { "Content-Type": type, ...SECURITY_HEADERS } });
}

const json = (value, status = 200) => respond(value, status);
const fail = (status, error) => json({ error }, status);

function registry(env) {
  const parsed = JSON.parse(env.REVIEWER_PASSKEYS || "{}");
  return {
    rp_id: env.RP_ID,
    origin: env.ORIGIN,
    passkeys: Array.isArray(parsed.passkeys) ? parsed.passkeys : [],
  };
}

function bearer(request, secret) {
  const header = request.headers.get("Authorization") || "";
  return Boolean(secret) && header.startsWith("Bearer ") && timingSafeEqual(header.slice(7), secret);
}

// The limit is in bytes, and the body is dropped as soon as it passes it.
async function readJson(request, limit) {
  const length = Number(request.headers.get("Content-Length") || "0");
  if (length > limit) throw new Error("too large");
  const chunks = [];
  let size = 0;
  if (request.body) {
    const reader = request.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        await reader.cancel();
        throw new Error("too large");
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

async function getJson(env, key) {
  const object = await env.REVIEWS.get(key);
  return object ? object.json() : null;
}

const putJson = (env, key, value) =>
  env.REVIEWS.put(key, JSON.stringify(value), { httpMetadata: { contentType: "application/json" } });

async function requireReviewer(request, env, deps) {
  return verifyAccessJwt(request.headers.get("Cf-Access-Jwt-Assertion"), {
    teamDomain: env.ACCESS_TEAM_DOMAIN,
    audience: env.ACCESS_AUD,
    allowedEmails: String(env.ALLOWED_EMAILS || "")
      .split(",")
      .map((e) => e.trim().toLowerCase())
      .filter(Boolean),
    fetchCerts: deps.fetchCerts,
  });
}

// A GitHub Actions job proves itself with an OIDC token for this site, minted
// for one named workflow on main. The optional shared tokens still work, for
// a setup that cannot use OIDC.
async function githubJob(request, env, deps, workflow, repository = env.GITHUB_REPO) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return false;
  try {
    await verifyGithubOidc(header.slice(7), {
      audience: env.ORIGIN,
      repository,
      workflow,
      fetchCerts: deps.fetchCerts,
    });
    return true;
  } catch {
    return false;
  }
}

const UPLOAD_WORKFLOW = "manifest-refresh.yml";
const APPLY_WORKFLOW = "manifest-review-apply.yml";

async function handleUpload(request, env, deps) {
  if (!bearer(request, env.UPLOAD_TOKEN) && !(await githubJob(request, env, deps, UPLOAD_WORKFLOW))) {
    return fail(401, "unauthorized");
  }
  let body;
  try {
    body = await readJson(request, MAX_UPLOAD);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const id = body?.review_id;
  if (!REVIEW_ID.test(id || "")) return fail(400, "bad review id");
  if (body.bundle?.format !== BUNDLE_FORMAT || body.candidate?.candidate !== true) {
    return fail(400, "not a review bundle");
  }
  const status = await getJson(env, `reviews/${id}/status.json`);
  if (status && status.state !== "pending") return fail(409, "this review was already decided");
  await putJson(env, `reviews/${id}/bundle.json`, body.bundle);
  await putJson(env, `reviews/${id}/candidate.json`, body.candidate);
  await putJson(env, `reviews/${id}/status.json`, {
    state: "pending",
    uploaded_at: new Date().toISOString(),
    added: body.bundle.added.length,
    removed: body.bundle.removed.length,
    needs_review: body.bundle.changed.filter((c) => c.needs_review).length,
  });
  return json({ ok: true }, 201);
}

async function handleList(env) {
  const listed = await env.REVIEWS.list({ prefix: "reviews/", delimiter: "/" });
  const reviews = [];
  for (const prefix of listed.delimitedPrefixes || []) {
    const id = prefix.split("/")[1];
    const status = await getJson(env, `reviews/${id}/status.json`);
    if (status) reviews.push({ id, ...status });
  }
  reviews.sort((a, b) => String(b.uploaded_at).localeCompare(String(a.uploaded_at)));
  return json({ reviews });
}

async function handleApprove(request, env, id, reviewer, deps) {
  const status = await getJson(env, `reviews/${id}/status.json`);
  const bundle = await getJson(env, `reviews/${id}/bundle.json`);
  if (!status || !bundle) return fail(404, "no such review");
  if (status.state !== "pending") return fail(409, "this review was already decided");
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const signed = body?.signed;
  if (!signed || signed.review_id !== id) return fail(400, "signed payload is for another review");
  const problems = validateDecisions(bundle, signed);
  if (problems.length) return json({ error: "decisions are incomplete", problems }, 422);
  let passkey;
  try {
    passkey = await verifyAssertion(signed, body.assertion, registry(env));
  } catch (error) {
    return fail(403, `signature rejected: ${error.message}`);
  }
  const approval = { format: APPROVAL_FORMAT, signed, assertion: body.assertion };
  await putJson(env, `reviews/${id}/approval.json`, approval);
  await putJson(env, `reviews/${id}/status.json`, {
    ...status,
    state: "approved",
    approved_at: new Date().toISOString(),
    approved_by: passkey.name,
    access_email: reviewer,
  });
  return dispatch(env, id, deps);
}

const PERMISSION_WORKFLOW = "manifest-permission-apply.yml";

async function handlePermissionChange(request, env, reviewer, deps) {
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const signed = body?.signed;
  let summary;
  try {
    summary = gatewaySummary(await deps.fetchManifest(env));
  } catch {
    return fail(502, "could not read the reviewed manifest from GitHub");
  }
  const problems = validatePermissionChange(summary, signed);
  if (problems.length) return json({ error: "the change is not acceptable", problems }, 422);
  const id = signed.change_id;
  if (await getJson(env, `changes/${id}/status.json`)) return fail(409, "this change id was already used");
  let passkey;
  try {
    passkey = await verifyAssertion(signed, body.assertion, registry(env));
  } catch (error) {
    return fail(403, `signature rejected: ${error.message}`);
  }
  await putJson(env, `changes/${id}/approval.json`, { format: APPROVAL_FORMAT, signed, assertion: body.assertion });
  await putJson(env, `changes/${id}/status.json`, {
    state: "approved",
    approved_at: new Date().toISOString(),
    approved_by: passkey.name,
    access_email: reviewer,
    base_manifest_version: summary.manifest_version,
    changes: Object.fromEntries(Object.entries(signed.changes).map(([n, c]) => [n, c.disposition])),
  });
  return dispatchChange(env, id, deps);
}

async function dispatchChange(env, id, deps) {
  const status = await getJson(env, `changes/${id}/status.json`);
  if (!status) return fail(404, "no such change");
  const result = await deps.dispatch(env, id, PERMISSION_WORKFLOW, { change_id: id });
  const { dispatch_error: _previous, ...rest } = status;
  await putJson(env, `changes/${id}/status.json`, result.ok
    ? { ...rest, dispatched_at: new Date().toISOString() }
    : { ...rest, dispatch_error: result.error });
  return result.ok
    ? json({ ok: true, dispatched: true, id })
    : json({ ok: true, dispatched: false, id, error: result.error }, 202);
}

async function handleChangeList(env) {
  const listed = await env.REVIEWS.list({ prefix: "changes/", delimiter: "/" });
  const changes = [];
  for (const prefix of listed.delimitedPrefixes || []) {
    const id = prefix.split("/")[1];
    const status = await getJson(env, `changes/${id}/status.json`);
    if (status) changes.push({ id, ...status });
  }
  changes.sort((a, b) => String(b.approved_at).localeCompare(String(a.approved_at)));
  return json({ changes });
}

// Separate from approval so a GitHub outage can be retried without re-signing.
async function dispatch(env, id, deps) {
  const status = await getJson(env, `reviews/${id}/status.json`);
  if (!status || status.state !== "approved") return fail(409, "only an approved review is dispatched");
  const result = await deps.dispatch(env, id);
  const { dispatch_error: _previous, ...rest } = status;
  await putJson(env, `reviews/${id}/status.json`, result.ok
    ? { ...rest, dispatched_at: new Date().toISOString() }
    : { ...rest, dispatch_error: result.error });
  return result.ok
    ? json({ ok: true, dispatched: true })
    : json({ ok: true, dispatched: false, error: result.error }, 202);
}

async function handleCheck(request, env, id) {
  const bundle = await getJson(env, `reviews/${id}/bundle.json`);
  if (!bundle) return fail(404, "no such review");
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  return json({ problems: validateDecisions(bundle, body?.signed ?? {}) });
}

// --- ainvest research live checks -----------------------------------------

async function handleResearchStart(request, env, reviewer, deps) {
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const signed = body?.signed;
  const problems = validateResearchRequest(signed);
  if (problems.length) return json({ error: "the request is not acceptable", problems }, 422);
  const id = signed.request_id;
  if (await getJson(env, `research/${id}/status.json`)) return fail(409, "this request id was already used");
  let passkey;
  try {
    passkey = await verifyAssertion(signed, body.assertion, registry(env));
  } catch (error) {
    return fail(403, `signature rejected: ${error.message}`);
  }
  const a = body.assertion;
  await putJson(env, `research/${id}/approval.json`, {
    format: RESEARCH_APPROVAL_FORMAT,
    signed,
    assertion: {
      credential_id: a.credential_id,
      authenticator_data: a.authenticator_data,
      client_data_json: a.client_data_json,
      signature: a.signature,
    },
  });
  await putJson(env, `research/${id}/status.json`, {
    state: "approved",
    mode: signed.mode,
    approved_at: new Date().toISOString(),
    approved_by: passkey.name,
    access_email: reviewer,
  });
  return dispatchResearch(env, id, deps);
}

async function dispatchResearch(env, id, deps) {
  const status = await getJson(env, `research/${id}/status.json`);
  if (!status) return fail(404, "no such research run");
  if (status.result_at) return fail(409, "this run already reported a result");
  // Each dispatch is a paid run and the signature stays valid for 15 minutes,
  // so one approval starts one run. Only a dispatch GitHub refused is retried.
  if (status.dispatched_at) return fail(409, "this run was already started; sign a new request to run again");
  const result = await deps.dispatch(env, id, RESEARCH_WORKFLOW, { request_id: id, mode: status.mode }, RESEARCH_REPO);
  const { dispatch_error: _previous, ...rest } = status;
  await putJson(env, `research/${id}/status.json`, result.ok
    ? { ...rest, state: "dispatched", dispatched_at: new Date().toISOString() }
    : { ...rest, dispatch_error: result.error });
  return result.ok
    ? json({ ok: true, dispatched: true, id })
    : json({ ok: true, dispatched: false, id, error: result.error }, 202);
}

async function handleResearchList(env) {
  const listed = await env.REVIEWS.list({ prefix: "research/", delimiter: "/" });
  const runs = [];
  for (const prefix of listed.delimitedPrefixes || []) {
    const id = prefix.split("/")[1];
    const status = await getJson(env, `research/${id}/status.json`);
    if (!status) continue;
    const result = status.result_at ? await getJson(env, `research/${id}/result.json`) : null;
    runs.push({ id, ...status, result });
  }
  runs.sort((a, b) => String(b.approved_at).localeCompare(String(a.approved_at)));
  return json({ runs });
}

async function handleResearchResult(request, env, id) {
  const status = await getJson(env, `research/${id}/status.json`);
  if (!status) return fail(404, "no such research run");
  // One result per run, and only for a run this site started.
  if (status.result_at) return fail(409, "this run already reported a result");
  if (!status.dispatched_at) return fail(409, "this run was not started by the site");
  let result;
  try {
    result = validateResearchResult(await readJson(request, MAX_RESEARCH_RESULT));
  } catch (error) {
    return fail(400, error.message === "too large" ? "result is larger than 1 MB" : error.message);
  }
  await putJson(env, `research/${id}/result.json`, result);
  const { dispatch_error: _previous, ...rest } = status;
  await putJson(env, `research/${id}/status.json`, {
    ...rest,
    state: "finished",
    result_at: new Date().toISOString(),
    outcome: result.outcome,
    run_url: result.run_url,
  });
  return json({ ok: true }, 201);
}

// --- releases ---------------------------------------------------------------
// A release is an annotated tag on a commit of main. The owner signs the
// version and the commit; release-tag.yml fetches that request, verifies the
// signature against the keys in the repository, checks the commit is on main
// and declares that version, and only then creates the tag. What this Worker
// checks first is a courtesy to the owner, not the control.

async function handleReleaseState(env, deps) {
  try {
    return json(await deps.fetchReleaseState(env));
  } catch (error) {
    console.warn(`release state unavailable: ${error.message}`);
    return fail(502, "could not read the repository state from GitHub");
  }
}

async function handleReleaseRequest(request, env, reviewer, deps) {
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const signed = body?.signed;
  const problems = validateReleaseRequest(signed, env.GITHUB_REPO);
  if (problems.length) return json({ error: "the request is not acceptable", problems }, 422);
  const id = signed.request_id;
  if (await getJson(env, `releases/${id}/status.json`)) return fail(409, "this request id was already used");
  let state;
  try {
    state = await deps.fetchReleaseState(env);
  } catch {
    return fail(502, "could not read the repository state from GitHub");
  }
  if (state.commit !== signed.commit || state.version !== signed.version) {
    return fail(409, "main moved since the page loaded; reload and sign again");
  }
  if (state.tag_exists) return fail(409, `v${signed.version} is already released`);
  let passkey;
  try {
    passkey = await verifyAssertion(signed, body.assertion, registry(env));
  } catch (error) {
    return fail(403, `signature rejected: ${error.message}`);
  }
  const a = body.assertion;
  await putJson(env, `releases/${id}/approval.json`, {
    format: APPROVAL_FORMAT,
    signed,
    assertion: {
      credential_id: a.credential_id,
      authenticator_data: a.authenticator_data,
      client_data_json: a.client_data_json,
      signature: a.signature,
    },
  });
  await putJson(env, `releases/${id}/status.json`, {
    state: "approved",
    version: signed.version,
    commit: signed.commit,
    approved_at: new Date().toISOString(),
    approved_by: passkey.name,
    access_email: reviewer,
  });
  return dispatchRelease(env, id, deps);
}

async function dispatchRelease(env, id, deps) {
  const status = await getJson(env, `releases/${id}/status.json`);
  if (!status) return fail(404, "no such release request");
  // One signature asks for one tag. Only a dispatch GitHub refused is retried;
  // a second run could do nothing anyway, because a tag is never replaced.
  if (status.dispatched_at) return fail(409, "this release was already started");
  const result = await deps.dispatch(env, id, RELEASE_WORKFLOW, { request_id: id });
  const { dispatch_error: _previous, ...rest } = status;
  await putJson(env, `releases/${id}/status.json`, result.ok
    ? { ...rest, state: "dispatched", dispatched_at: new Date().toISOString() }
    : { ...rest, dispatch_error: result.error });
  return result.ok
    ? json({ ok: true, dispatched: true, id })
    : json({ ok: true, dispatched: false, id, error: result.error }, 202);
}

async function handleReleaseList(env) {
  const listed = await env.REVIEWS.list({ prefix: "releases/", delimiter: "/" });
  const releases = [];
  for (const prefix of listed.delimitedPrefixes || []) {
    const id = prefix.split("/")[1];
    const status = await getJson(env, `releases/${id}/status.json`);
    if (status) releases.push({ id, ...status });
  }
  releases.sort((a, b) => String(b.approved_at).localeCompare(String(a.approved_at)));
  return json({ releases });
}

export async function dispatchWorkflow(
  env, id, workflow = "manifest-review-apply.yml", inputs = { review_id: id }, repository = env.GITHUB_REPO,
) {
  const response = await fetch(
    `https://api.github.com/repos/${repository}/actions/workflows/${workflow}/dispatches`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "rh-mcp-review-site",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify({ ref: "main", inputs }),
    },
  );
  return response.status === 204 ? { ok: true } : { ok: false, error: `GitHub answered ${response.status}` };
}

const certCache = new Map();
async function fetchCerts(url) {
  const hit = certCache.get(url);
  if (hit && hit.until > Date.now()) return hit.value;
  const value = await (await fetch(url)).json();
  certCache.set(url, { value, until: Date.now() + 10 * 60 * 1000 });
  return value;
}

// The reviewed manifest on main is the source of truth for what the gateway
// exposes; read it from the public repository, cached at the edge for 5 min.
export async function fetchManifest(env) {
  const url = `https://raw.githubusercontent.com/${env.GITHUB_REPO}/main/src/rh_mcp/manifests/read-manifest.json`;
  const response = await fetch(url, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
  return response.json();
}

// What a release would tag: the head of main, the version it declares, its
// changelog section, and whether that version already has a tag. Everything
// here is public; the dispatch token is sent only to get GitHub's signed-in
// rate limit.
export async function fetchReleaseState(env) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "rh-mcp-review-site",
    "X-GitHub-Api-Version": "2022-11-28",
    ...(env.GITHUB_DISPATCH_TOKEN ? { Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}` } : {}),
  };
  const api = `https://api.github.com/repos/${env.GITHUB_REPO}`;
  // The token is scoped for dispatching; if GitHub will not read with it, ask
  // again as anyone, since nothing read here is private.
  const { Authorization: _token, ...anonymous } = headers;
  const get = async (url) => {
    const response = await fetch(url, { headers });
    return response.status === 401 || response.status === 403 ? fetch(url, { headers: anonymous }) : response;
  };
  const head = await get(`${api}/commits/main`);
  if (!head.ok) throw new Error(`GitHub answered ${head.status} for main`);
  const commit = await head.json();
  const raw = async (file) => {
    const response = await fetch(`https://raw.githubusercontent.com/${env.GITHUB_REPO}/${commit.sha}/${file}`);
    if (!response.ok) throw new Error(`GitHub answered ${response.status} for ${file}`);
    return response.text();
  };
  const version = projectVersion(await raw("pyproject.toml"));
  if (!version) throw new Error("main declares no version");
  const tag = await get(`${api}/git/ref/tags/v${version}`);
  if (tag.status !== 200 && tag.status !== 404) throw new Error(`GitHub answered ${tag.status} for the tag`);
  const latest = await get(`${api}/releases/latest`);
  return {
    repo: env.GITHUB_REPO,
    commit: commit.sha,
    commit_message: String(commit.commit?.message || "").split("\n")[0].slice(0, 200),
    committed_at: commit.commit?.committer?.date || null,
    version,
    tag_exists: tag.status === 200,
    latest_release: latest.ok ? (await latest.json()).tag_name : null,
    notes: changelogSection(await raw("CHANGELOG.md"), version),
  };
}

// ---------------------------------------------------------------- live orders
//
// ainvest's v1 live path: the Mac publishes a request, the owner signs approve
// or reject here with a passkey, the Mac fetches the decision and verifies it
// against the request it kept. This site only relays; it never places orders.

const MAX_LIVE_REQUEST = 64 * 1024;

async function handleLiveOrderPublish(request, env) {
  let body;
  try {
    body = await readJson(request, MAX_LIVE_REQUEST);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const order = body?.request;
  const problems = validateLiveOrderRequest(order, { rpId: env.RP_ID, origin: env.ORIGIN });
  if (problems.length) return json({ error: "the request is not acceptable", problems }, 422);
  const id = order.request_id;
  if (await getJson(env, `live-orders/${id}/status.json`)) return fail(409, "this request id was already used");
  await putJson(env, `live-orders/${id}/request.json`, order);
  await putJson(env, `live-orders/${id}/status.json`, {
    state: "pending",
    symbol: order.order.symbol,
    side: order.order.side,
    quantity: order.order.quantity,
    limit_price: order.order.limit_price,
    maximum_notional: order.order.maximum_notional,
    expires_at: order.expires_at,
    published_at: new Date().toISOString(),
  });
  return json({ id }, 201);
}

async function handleLiveOrderList(env) {
  const listed = await env.REVIEWS.list({ prefix: "live-orders/", delimiter: "/" });
  const orders = [];
  for (const prefix of listed.delimitedPrefixes || []) {
    const id = prefix.split("/")[1];
    const status = await getJson(env, `live-orders/${id}/status.json`);
    if (status) orders.push({ id, ...status, expired: status.state === "pending" && Date.parse(status.expires_at) <= Date.now() });
  }
  orders.sort((a, b) => String(b.published_at).localeCompare(String(a.published_at)));
  return json({ orders });
}

async function handleLiveOrderDecide(request, env, id, reviewer, deps) {
  const status = await getJson(env, `live-orders/${id}/status.json`);
  const order = await getJson(env, `live-orders/${id}/request.json`);
  if (!status || !order) return fail(404, "no such order");
  if (status.state !== "pending") return fail(409, "this order was already decided");
  let body;
  try {
    body = await readJson(request, MAX_APPROVAL);
  } catch {
    return fail(400, "body must be JSON within the size limit");
  }
  const decision = body?.decision;
  if (decision !== "approve" && decision !== "reject") return fail(422, "decision must be approve or reject");
  if (decision === "approve" && Date.parse(order.expires_at) <= Date.now()) {
    return fail(409, "this order has expired");
  }
  let passkey;
  try {
    passkey = await verifyAssertion(liveOrderSigned(order, decision), body.assertion, registry(env));
  } catch (error) {
    return fail(403, `signature rejected: ${error.message}`);
  }
  const a = body.assertion;
  const decidedAt = new Date().toISOString();
  await putJson(env, `live-orders/${id}/decision.json`, {
    format: LIVE_ORDER_FORMAT,
    request_id: id,
    decision,
    request: order,
    assertion: {
      credential_id: a.credential_id,
      authenticator_data: a.authenticator_data,
      client_data_json: a.client_data_json,
      signature: a.signature,
    },
  });
  await putJson(env, `live-orders/${id}/status.json`, {
    ...status,
    state: decision === "approve" ? "approved" : "rejected",
    decided_at: decidedAt,
    decided_by: passkey.name,
    access_email: reviewer,
  });
  return json({ id, decision });
}

export async function handle(
  request, env, deps = { fetchCerts, dispatch: dispatchWorkflow, fetchManifest, fetchReleaseState },
) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === "POST" && path === "/api/upload") return handleUpload(request, env, deps);

  const ci = path.match(/^\/api\/ci\/reviews\/([0-9a-f]{16})\/(approval|candidate)$/);
  if (ci && method === "GET") {
    if (!bearer(request, env.CI_TOKEN) && !(await githubJob(request, env, deps, APPLY_WORKFLOW))) {
      return fail(401, "unauthorized");
    }
    const value = await getJson(env, `reviews/${ci[1]}/${ci[2]}.json`);
    return value ? json(value) : fail(404, "not found");
  }

  const ciChange = path.match(/^\/api\/ci\/changes\/([0-9a-f]{16})\/approval$/);
  if (ciChange && method === "GET") {
    if (!bearer(request, env.CI_TOKEN) && !(await githubJob(request, env, deps, PERMISSION_WORKFLOW))) {
      return fail(401, "unauthorized");
    }
    const value = await getJson(env, `changes/${ciChange[1]}/approval.json`);
    return value ? json(value) : fail(404, "not found");
  }

  const ciRelease = path.match(/^\/api\/ci\/releases\/([0-9a-f]{16})\/approval$/);
  if (ciRelease && method === "GET") {
    if (!(await githubJob(request, env, deps, RELEASE_WORKFLOW))) return fail(401, "unauthorized");
    const value = await getJson(env, `releases/${ciRelease[1]}/approval.json`);
    return value ? json(value) : fail(404, "not found");
  }

  // ainvest's research workflow, proven by its own OIDC token. Cloudflare
  // Access must let this path through; the token is the only credential.
  const ciResearch = path.match(/^\/api\/research-runs\/([0-9a-f]{16})\/(approval|result)$/);
  if (ciResearch) {
    const [, id, what] = ciResearch;
    if ((what === "approval" && method !== "GET") || (what === "result" && method !== "POST")) {
      return fail(405, "method not allowed");
    }
    if (!(await githubJob(request, env, deps, RESEARCH_WORKFLOW, RESEARCH_REPO))) {
      return fail(401, "unauthorized");
    }
    if (what === "result") return handleResearchResult(request, env, id);
    const value = await getJson(env, `research/${id}/approval.json`);
    return value ? json(value) : fail(404, "not found");
  }

  // ainvest on the Mac, with its own bearer token. Access must let /api/mac
  // through; the token can publish a request and read a decision, nothing else.
  const mac = path.match(/^\/api\/mac\/live-orders(?:\/([0-9a-f]{16})\/decision)?$/);
  if (mac) {
    if (!bearer(request, env.LIVE_ORDER_TOKEN)) return fail(401, "unauthorized");
    if (!mac[1] && method === "POST") return handleLiveOrderPublish(request, env);
    if (mac[1] && method === "GET") {
      const value = await getJson(env, `live-orders/${mac[1]}/decision.json`);
      return value ? json(value) : fail(404, "no decision yet");
    }
    return fail(405, "method not allowed");
  }

  // Everything else is the reviewer's, behind Access. A state-changing request
  // must also come from this origin, so another site cannot ride the cookie.
  if (method !== "GET" && request.headers.get("Origin") !== env.ORIGIN) {
    return fail(403, "forbidden");
  }
  let reviewer;
  try {
    reviewer = await requireReviewer(request, env, deps);
  } catch (error) {
    // The reason goes to the Worker log only, never to the caller.
    console.warn(`reviewer refused: ${error.message}`);
    return fail(403, "forbidden");
  }

  if (method === "GET" && (path === "/" || path === "/index.html" || path === "/register")) {
    return respond(INDEX_HTML, 200, "text/html; charset=utf-8");
  }
  if (method === "GET" && path === "/app.js") return respond(APP_JS, 200, "text/javascript; charset=utf-8");
  if (method === "GET" && path === "/register.js") {
    return respond(REGISTER_JS, 200, "text/javascript; charset=utf-8");
  }
  if (method === "GET" && path === "/api/config") {
    const reg = registry(env);
    return json({
      reviewer,
      rp_id: reg.rp_id,
      credential_ids: reg.passkeys.map((p) => p.credential_id),
    });
  }
  if (method === "GET" && path === "/api/reviews") return handleList(env);
  if (method === "GET" && path === "/api/changes") return handleChangeList(env);
  if (method === "POST" && path === "/api/changes") return handlePermissionChange(request, env, reviewer, deps);
  const change = path.match(/^\/api\/changes\/([0-9a-f]{16})\/dispatch$/);
  if (change && method === "POST") return dispatchChange(env, change[1], deps);
  if (method === "GET" && path === "/api/research/runs") return handleResearchList(env);
  if (method === "POST" && path === "/api/research/runs") return handleResearchStart(request, env, reviewer, deps);
  const research = path.match(/^\/api\/research\/runs\/([0-9a-f]{16})\/dispatch$/);
  if (research && method === "POST") return dispatchResearch(env, research[1], deps);
  if (method === "GET" && path === "/api/release") return handleReleaseState(env, deps);
  if (method === "GET" && path === "/api/releases") return handleReleaseList(env);
  if (method === "POST" && path === "/api/releases") return handleReleaseRequest(request, env, reviewer, deps);
  const release = path.match(/^\/api\/releases\/([0-9a-f]{16})\/dispatch$/);
  if (release && method === "POST") return dispatchRelease(env, release[1], deps);
  if (method === "GET" && path === "/api/live-orders") return handleLiveOrderList(env);
  const live = path.match(/^\/api\/live-orders\/([0-9a-f]{16})(?:\/(decide))?$/);
  if (live) {
    const [, id, action] = live;
    if (method === "GET" && !action) {
      const order = await getJson(env, `live-orders/${id}/request.json`);
      const status = await getJson(env, `live-orders/${id}/status.json`);
      return order ? json({ id, status, request: order }) : fail(404, "no such order");
    }
    if (method === "POST" && action === "decide") return handleLiveOrderDecide(request, env, id, reviewer, deps);
  }
  if (method === "GET" && path === "/api/gateway") {
    try {
      return json(gatewaySummary(await deps.fetchManifest(env)));
    } catch (error) {
      console.warn(`gateway manifest unavailable: ${error.message}`);
      return fail(502, "could not read the reviewed manifest from GitHub");
    }
  }
  const one = path.match(/^\/api\/reviews\/([0-9a-f]{16})(?:\/(approve|check|dispatch))?$/);
  if (one) {
    const [, id, action] = one;
    if (method === "GET" && !action) {
      const bundle = await getJson(env, `reviews/${id}/bundle.json`);
      const status = await getJson(env, `reviews/${id}/status.json`);
      return bundle ? json({ id, status, bundle }) : fail(404, "no such review");
    }
    if (method === "POST" && action === "check") return handleCheck(request, env, id);
    if (method === "POST" && action === "approve") return handleApprove(request, env, id, reviewer, deps);
    if (method === "POST" && action === "dispatch") return dispatch(env, id, deps);
  }
  return fail(404, "not found");
}

export default { fetch: (request, env) => handle(request, env) };
