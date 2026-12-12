// The reviewer's page. Every provider-derived string (names, descriptions,
// schemas, reasons) is untrusted and is only ever written with textContent.
import { b64urlDecode, b64urlEncode, canonicalJson, challengeFor, sha256 } from "./lib.js";

export const INDEX_HTML = `<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Robinhood 工具审核</title>
<style>
  :root { color-scheme: light dark; --line: #8884; --warn: #c0392b; --ok: #1e8449; --muted: #888; }
  body { font: 15px/1.5 system-ui, sans-serif; max-width: 980px; margin: 0 auto; padding: 24px; }
  h1 { font-size: 20px; } h2 { font-size: 17px; margin-top: 28px; } h3 { font-size: 15px; margin: 0; }
  .card { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin: 12px 0; }
  .muted { color: var(--muted); } .warn { color: var(--warn); } .ok { color: var(--ok); }
  .tag { display: inline-block; border: 1px solid var(--line); border-radius: 4px; padding: 0 6px; margin: 2px 4px 2px 0; font-size: 12px; }
  .tag.trading { border-color: var(--warn); color: var(--warn); }
  pre { white-space: pre-wrap; word-break: break-word; font-size: 12px; background: #8881; padding: 8px; border-radius: 6px; max-height: 260px; overflow: auto; }
  textarea { width: 100%; min-height: 54px; font: inherit; box-sizing: border-box; }
  label { margin-right: 14px; } button { font: inherit; padding: 6px 14px; }
  .row { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; margin: 8px 0; }
  a { color: inherit; }
</style>
</head>
<body>
<main id="app"><p class="muted">加载中…</p></main>
<script src="/app.js" type="module"></script>
</body>
</html>`;

const shared = [canonicalJson, b64urlEncode, b64urlDecode, sha256, challengeFor]
  .map((fn) => fn.toString())
  .join("\n\n");

export const APP_JS = `${shared}

const app = document.getElementById("app");

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok && response.status !== 202) throw Object.assign(new Error(body.error || response.status), { body });
  return body;
}

const CATEGORY_LABEL = {
  trading: "交易类（只能拒绝）", account_control: "账户控制", mutation: "写入类",
  evaluate: "计算/预览", read: "读取类", unknown: "无法识别",
};
const STATE_LABEL = { pending: "待审核", approved: "已批准" };

async function showList() {
  const { reviews } = await api("/api/reviews");
  if (location.pathname === "/register") return showRegister();
  app.replaceChildren(
    nav("review"),
    el("h1", {}, "Robinhood 工具变更审核"),
    el("p", {}, el("a", { href: "/register" }, "注册审核 passkey")),
    reviews.length
      ? reviews.map((r) =>
          el("div", { class: "card" },
            el("h3", {}, el("a", { href: "#/review/" + r.id }, r.id)),
            el("div", { class: "muted" },
              (STATE_LABEL[r.state] || r.state) + " · 新增 " + r.added + " · 删除 " + r.removed +
              " · 需复核 " + r.needs_review + " · 上传于 " + r.uploaded_at),
            r.dispatch_error ? el("div", { class: "warn" }, "触发 GitHub 失败：" + r.dispatch_error) : null))
      : el("p", { class: "muted" }, "没有待审核的变更。"),
  );
}

function nav(current) {
  const link = (key, href, text) => key === current ? el("strong", {}, text) : el("a", { href }, text);
  return el("div", { class: "row muted" }, link("gateway", "#/gateway", "网关现有能力"), "·", link("review", "#/", "待审核变更"));
}

const GATEWAY_GROUPS = [
  ["read", "可用 · 只读", "ok", "默认开启。只读取数据，不改变账户里的任何东西。"],
  ["write", "可用 · 写入（默认关闭）", "", "只改自选列表、保存的筛选等，不涉及交易。默认关闭，只有调用方在 Python API 里显式设置 allow_mutations=True 才能用。"],
  ["denied", "不开放", "warn", "网关拒绝调用，任何设置都打不开。包括所有下单、撤单、行权等交易功能。"],
];

function firstSentence(text) {
  const cut = text.search(/[.!?](\\s|$)/);
  return cut > 0 ? text.slice(0, cut + 1) : text;
}

async function showGateway() {
  const g = await api("/api/gateway");
  const search = el("input", { type: "search", placeholder: "搜索工具名或说明", style: "width:100%;font:inherit;padding:6px" });
  const body = el("div");
  function render() {
    const q = search.value.trim().toLowerCase();
    const match = (t) => !q || t.name.toLowerCase().includes(q) || t.description.toLowerCase().includes(q) || t.rationale.toLowerCase().includes(q);
    body.replaceChildren(...GATEWAY_GROUPS.map(([state, title, cls, note]) => {
      const tools = g.tools.filter((t) => t.state === state && match(t));
      return el("section", {},
        el("h2", { class: cls }, title + "（" + tools.length + "）"),
        el("p", { class: "muted" }, note),
        tools.map((t) => el("details", { class: "card" },
          el("summary", {}, el("strong", {}, t.name),
            t.provider_name !== t.name ? el("span", { class: "muted" }, "（Robinhood 名：" + t.provider_name + "）") : null,
            el("div", { class: "muted" }, firstSentence(t.description))),
          el("p", {}, t.description),
          el("p", {}, el("strong", {}, "审核理由："), t.rationale),
          t.arguments.length
            ? el("div", { class: "muted" }, "参数：", t.arguments.map((a) => el("span", { class: "tag" }, a.name + (a.required ? " *" : ""))))
            : el("div", { class: "muted" }, "无参数"),
          el("div", { class: "muted" }, "Robinhood 标注只读：" + (t.read_only_hint ? "是" : "否")))));
    }));
  }
  search.addEventListener("input", render);
  app.replaceChildren(
    nav("gateway"),
    el("h1", {}, "rh-mcp 网关现有能力"),
    el("p", {}, "共 " + g.counts.total + " 个 Robinhood 工具：",
      el("span", { class: "ok" }, g.counts.read + " 个只读可用"), "，",
      g.counts.write + " 个写入（默认关闭），",
      el("span", { class: "warn" }, g.counts.denied + " 个不开放"), "。"),
    el("p", { class: "muted" }, "来源：仓库 main 分支上已审核的 manifest " + g.manifest_version + "，审核于 " + String(g.reviewed_at).slice(0, 10) + "。digest " + g.full_manifest_digest),
    search,
    body,
  );
  render();
}

function schemaChangeList(changes) {
  return el("ul", {}, changes.map((c) =>
    el("li", { class: c.widening ? "warn" : "" },
      (c.widening ? "放宽 " : "") + (c.path || "(root)") + "：" + c.kind + (c.detail ? " — " + c.detail : ""))));
}

async function showReview(id) {
  const [{ bundle, status }, config] = await Promise.all([api("/api/reviews/" + id), api("/api/config")]);
  const decided = status?.state !== "pending";
  const decisions = { added: {}, removed: [], changed_allowed: {} };
  const message = el("div");

  const addedCards = bundle.added.map((tool) => {
    const d = (decisions.added[tool.name] = {
      capability: tool.name, disposition: "denied", mutates: tool.suggested_mutates, rationale: "",
    });
    const trading = tool.category === "trading";
    const radio = (value, text) => {
      const input = el("input", { type: "radio", name: "d-" + tool.name, value });
      if (value === "denied") input.checked = true;
      if (value === "allowed" && trading) input.disabled = true;
      if (decided) input.disabled = true;
      input.addEventListener("change", () => { d.disposition = value; });
      return el("label", {}, input, " " + text);
    };
    const mutates = el("input", { type: "checkbox" });
    mutates.checked = d.mutates;
    mutates.disabled = decided;
    mutates.addEventListener("change", () => { d.mutates = mutates.checked; });
    const rationale = el("textarea", { placeholder: "理由（至少 20 个字符）：为什么允许或拒绝" });
    rationale.disabled = decided;
    rationale.addEventListener("input", () => { d.rationale = rationale.value; });
    return el("div", { class: "card" },
      el("h3", {}, tool.name),
      el("div", {}, el("span", { class: "tag" + (trading ? " trading" : "") }, CATEGORY_LABEL[tool.category] || tool.category),
        tool.flags.map((f) => el("span", { class: "tag" }, f))),
      el("div", { class: "muted" }, tool.category_note),
      el("div", {}, "参数：" + (tool.inputs.join(", ") || "无") + (tool.required.length ? "（必填：" + tool.required.join(", ") + "）" : "")),
      el("div", {}, "注解：" + JSON.stringify(tool.annotations)),
      el("ul", {}, tool.reasons.map((r) => el("li", {}, r))),
      el("details", {}, el("summary", {}, "provider 描述（不可信文本）"), el("pre", {}, tool.description || "(无)")),
      el("details", {}, el("summary", {}, "输入 schema"), el("pre", {}, JSON.stringify(tool.input_schema, null, 2))),
      el("div", { class: "row" }, radio("denied", "拒绝"), radio("allowed", "允许"),
        el("label", {}, mutates, " 会改变状态 (mutates)")),
      rationale);
  });

  const removedCards = bundle.removed.map((tool) => {
    const box = el("input", { type: "checkbox" });
    box.disabled = decided;
    box.addEventListener("change", () => {
      decisions.removed = decisions.removed.filter((n) => n !== tool.name);
      if (box.checked) decisions.removed.push(tool.name);
    });
    return el("div", { class: "card" }, el("h3", {}, tool.name),
      el("div", { class: tool.was === "allowed" ? "warn" : "muted" },
        "原来是 " + tool.was + (tool.was === "allowed" ? "：调用它的 consumer 之后会被拒绝" : "")),
      el("label", {}, box, " 已知悉，从 manifest 删除"));
  });

  const changedCards = bundle.changed.map((change) => {
    const parts = [el("h3", {}, change.name + "（" + change.disposition + "）" + (change.needs_review ? " — 需复核" : ""))];
    change.risk.forEach((r) => parts.push(el("div", { class: "warn" }, r)));
    if (change.input_changes.length) parts.push(el("div", {}, "输入 schema："), schemaChangeList(change.input_changes));
    if (change.output_changes.length) parts.push(el("div", {}, "输出 schema："), schemaChangeList(change.output_changes));
    if (change.annotation_changes.length) parts.push(el("div", {}, "注解：" + change.annotation_changes.join("; ")));
    if (change.description_changed) parts.push(el("div", { class: "muted" }, "描述文字有变化"));
    if (change.needs_review) {
      const d = (decisions.changed_allowed[change.name] = { action: "keep", rationale: "" });
      const select = el("select", {}, el("option", { value: "keep" }, "保持允许"), el("option", { value: "deny" }, "改为拒绝"));
      select.disabled = decided;
      select.addEventListener("change", () => { d.action = select.value; });
      const rationale = el("textarea", { placeholder: "理由（至少 20 个字符）" });
      rationale.disabled = decided;
      rationale.addEventListener("input", () => { d.rationale = rationale.value; });
      parts.push(el("div", { class: "row" }, select), rationale);
    }
    return el("div", { class: "card" }, ...parts);
  });

  const signed = () => ({
    review_id: id,
    candidate_sha256: bundle.candidate_sha256,
    base_manifest_digest: bundle.base_manifest_digest,
    decisions: {
      added: Object.fromEntries(Object.entries(decisions.added).map(([k, v]) =>
        [k, { capability: v.capability, disposition: v.disposition, mutates: v.mutates, rationale: v.rationale.trim() }])),
      removed: [...decisions.removed].sort(),
      changed_allowed: Object.fromEntries(Object.entries(decisions.changed_allowed).map(([k, v]) =>
        [k, { action: v.action, rationale: v.rationale.trim() }])),
    },
  });

  async function approve() {
    message.replaceChildren();
    const payload = signed();
    try {
      const { problems } = await api("/api/reviews/" + id + "/check", { method: "POST", body: JSON.stringify({ signed: payload }) });
      if (problems.length) {
        message.replaceChildren(el("div", { class: "warn" }, "还不能提交："), el("ul", { class: "warn" }, problems.map((p) => el("li", {}, p))));
        return;
      }
      if (!config.credential_ids.length) throw new Error("还没有注册审核 passkey");
      const credential = await navigator.credentials.get({
        publicKey: {
          challenge: await challengeFor(payload),
          rpId: config.rp_id,
          allowCredentials: config.credential_ids.map((cid) => ({ type: "public-key", id: b64urlDecode(cid) })),
          userVerification: "required",
          timeout: 120000,
        },
      });
      const assertion = {
        credential_id: b64urlEncode(credential.rawId),
        authenticator_data: b64urlEncode(credential.response.authenticatorData),
        client_data_json: b64urlEncode(credential.response.clientDataJSON),
        signature: b64urlEncode(credential.response.signature),
      };
      const result = await api("/api/reviews/" + id + "/approve", { method: "POST", body: JSON.stringify({ signed: payload, assertion }) });
      message.replaceChildren(el("div", { class: result.dispatched ? "ok" : "warn" },
        result.dispatched ? "已签名批准。GitHub Actions 会验证签名并开 manifest PR，请在 GitHub 上 approve 合并。"
          : "已签名批准，但触发 GitHub 失败：" + result.error + "。可以稍后在此页重试。"));
    } catch (error) {
      const problems = error.body?.problems;
      message.replaceChildren(el("div", { class: "warn" }, "提交失败：" + error.message),
        problems ? el("ul", { class: "warn" }, problems.map((p) => el("li", {}, p))) : null);
    }
  }

  async function retry() {
    const result = await api("/api/reviews/" + id + "/dispatch", { method: "POST", body: "{}" });
    message.replaceChildren(el("div", { class: result.dispatched ? "ok" : "warn" }, result.dispatched ? "已重新触发。" : "仍然失败：" + result.error));
  }

  app.replaceChildren(
    el("p", {}, el("a", { href: "#/" }, "← 全部变更")),
    el("h1", {}, "审核 " + id),
    el("div", { class: "muted" }, "基线 manifest " + bundle.base_manifest_version + " · 工具 " + bundle.prior_count + " → " + bundle.observed_count + " · 观测于 " + bundle.observed_at),
    el("p", { class: "muted" }, "分类和风险标记是启发式建议，所有新工具默认拒绝；交易类工具不能允许。提交时会用你的 passkey 对这些决定签名，GitHub 上会再验证一遍。"),
    decided ? el("p", { class: "ok" }, "这次变更已经由 " + (status.approved_by || "") + " 批准。") : null,
    bundle.added.length ? [el("h2", {}, "新增工具（" + bundle.added.length + "）"), addedCards] : null,
    bundle.removed.length ? [el("h2", {}, "删除的工具（" + bundle.removed.length + "）"), removedCards] : null,
    bundle.changed.length ? [el("h2", {}, "有变化的已审核工具（" + bundle.changed.length + "）"), changedCards] : null,
    decided
      ? (status.dispatch_error ? el("div", { class: "row" }, el("button", { onclick: retry }, "重试触发 GitHub")) : null)
      : el("div", { class: "row" }, el("button", { onclick: approve }, "用 passkey 签名并批准")),
    message,
  );
}

async function route() {
  try {
    if (location.pathname === "/register") return showRegister();
    if (location.hash === "#/gateway") return await showGateway();
    const match = location.hash.match(/^#\\/review\\/([0-9a-f]{16})$/);
    if (match) return await showReview(match[1]);
    return await showList();
  } catch (error) {
    app.replaceChildren(el("p", { class: "warn" }, "出错了：" + error.message));
  }
}

async function showRegister() {
  const { registerPasskey } = await import("/register.js");
  const config = await api("/api/config");
  const output = el("pre");
  app.replaceChildren(
    el("p", {}, el("a", { href: "/" }, "← 返回")),
    el("h1", {}, "注册审核 passkey"),
    el("p", {}, "生成后把下面的 JSON 加进仓库 .github/reviewer-passkeys.json 的 passkeys 数组（走 PR），并同步到 Worker 的 REVIEWER_PASSKEYS。只有这里登记过的公钥签的审核才会被接受。"),
    el("div", { class: "row" }, el("button", { onclick: async () => {
      try { output.textContent = JSON.stringify(await registerPasskey(config), null, 2); }
      catch (error) { output.textContent = "失败：" + error.message; }
    } }, "创建 passkey")),
    output,
  );
}

window.addEventListener("hashchange", route);
route();
`;

export const REGISTER_JS = `${b64urlEncode.toString()}

export async function registerPasskey(config) {
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: config.rp_id, name: "rh-mcp review" },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: config.reviewer, displayName: config.reviewer },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none",
      timeout: 120000,
    },
  });
  if (credential.response.getPublicKeyAlgorithm() !== -7) throw new Error("only ES256 passkeys are supported");
  const spki = new Uint8Array(credential.response.getPublicKey());
  let binary = "";
  for (const byte of spki) binary += String.fromCharCode(byte);
  return {
    credential_id: b64urlEncode(credential.rawId),
    name: config.reviewer,
    public_key_spki: btoa(binary),
    registered_at: new Date().toISOString(),
  };
}
`;
