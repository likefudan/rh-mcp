// The reviewer's site. Every provider-derived string (names, descriptions,
// schemas, reasons) is untrusted and is only ever written with textContent.
//
// APP_JS is shipped as a string: keep it free of backticks, dollar-brace and
// backslashes so the template literal below stays a plain copy.
import { b64urlDecode, b64urlEncode, canonicalJson, challengeFor, liveOrderSigned, recommendReview, sha256 } from "./lib.js";

export const INDEX_HTML = `<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Trading Desk</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #f6f7f9; --panel: #fff; --side: #111827; --side-fg: #cbd5e1; --side-active: #1f2937;
    --fg: #111827; --muted: #6b7280; --line: #e5e7eb; --accent: #2563eb;
    --read: #047857; --read-bg: #d1fae5; --write: #1d4ed8; --write-bg: #dbeafe;
    --denied: #4b5563; --denied-bg: #e5e7eb; --locked: #b91c1c; --locked-bg: #fee2e2;
    --warn: #b45309; --warn-bg: #fef3c7; --radius: 12px;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b0f17; --panel: #111827; --side: #05080d; --side-active: #1f2937; --fg: #e5e7eb;
      --muted: #9ca3af; --line: #1f2937; --accent: #60a5fa;
      --read: #34d399; --read-bg: #064e3b; --write: #93c5fd; --write-bg: #1e3a8a;
      --denied: #d1d5db; --denied-bg: #374151; --locked: #fca5a5; --locked-bg: #7f1d1d;
      --warn: #fcd34d; --warn-bg: #78350f;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans SC", sans-serif; background: var(--bg); color: var(--fg); }
  a { color: var(--accent); text-decoration: none; } a:hover { text-decoration: underline; }
  .shell { display: grid; grid-template-columns: 232px 1fr; min-height: 100vh; }
  .side { background: var(--side); color: var(--side-fg); padding: 20px 12px; position: sticky; top: 0; height: 100vh; overflow: auto; }
  .brand { color: #fff; font-weight: 700; font-size: 15px; padding: 4px 10px 18px; }
  .brand small { display: block; color: var(--side-fg); font-weight: 400; font-size: 12px; opacity: .7; }
  .nav a { display: flex; align-items: center; gap: 10px; color: var(--side-fg); padding: 8px 10px; border-radius: 8px; margin: 2px 0; }
  .nav a:hover { background: var(--side-active); text-decoration: none; }
  .nav a.active { background: var(--side-active); color: #fff; font-weight: 600; }
  .nav .sub a { padding: 6px 10px 6px 36px; font-size: 13px; }
  .nav .count { margin-left: auto; font-size: 12px; opacity: .75; }
  .nav .group { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; opacity: .5; padding: 16px 10px 4px; }
  main { padding: 28px 36px 120px; max-width: 1180px; width: 100%; }
  h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 16px; margin: 28px 0 10px; } h3 { font-size: 15px; margin: 0; }
  .sub-title { color: var(--muted); margin: 0 0 20px; }
  .muted { color: var(--muted); } .warn { color: var(--warn); } .ok { color: var(--read); }
  .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; }
  .tile { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px 18px; display: block; color: inherit; }
  a.tile:hover { border-color: var(--accent); text-decoration: none; }
  .tile .n { font-size: 30px; font-weight: 700; line-height: 1.1; margin: 6px 0 2px; }
  .tile .label { color: var(--muted); font-size: 13px; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px 18px; margin: 12px 0; }
  .badge { display: inline-flex; align-items: center; gap: 4px; border-radius: 999px; padding: 1px 10px; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .b-read { color: var(--read); background: var(--read-bg); } .b-write { color: var(--write); background: var(--write-bg); }
  .b-denied { color: var(--denied); background: var(--denied-bg); } .b-locked { color: var(--locked); background: var(--locked-bg); }
  .b-warn { color: var(--warn); background: var(--warn-bg); }
  .tag { display: inline-block; border: 1px solid var(--line); border-radius: 6px; padding: 0 7px; margin: 2px 4px 2px 0; font-size: 12px; font-family: ui-monospace, Menlo, monospace; }
  .tag.trading { border-color: var(--locked); color: var(--locked); }
  .toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin: 16px 0; }
  .toolbar input[type=search] { flex: 1; min-width: 220px; }
  input[type=search], textarea, select { font: inherit; color: inherit; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; }
  textarea { width: 100%; min-height: 70px; }
  button { font: inherit; border: 1px solid var(--line); background: var(--panel); color: inherit; border-radius: 8px; padding: 7px 14px; cursor: pointer; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  button.danger { color: var(--locked); border-color: var(--locked); }
  button:disabled { opacity: .5; cursor: not-allowed; }
  .seg { display: inline-flex; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
  .seg button { border: 0; border-radius: 0; } .seg button.on { background: var(--accent); color: #fff; }
  table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; }
  th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-size: 12px; color: var(--muted); font-weight: 600; background: var(--bg); }
  tbody tr { cursor: pointer; } tbody tr:hover { background: var(--bg); }
  tr.staged td:first-child { box-shadow: inset 3px 0 0 var(--warn); }
  td.nw, th.nw { white-space: nowrap; width: 1%; }
  tr.detail td { padding-top: 0; font-size: 13px; }
  td .name { font-family: ui-monospace, Menlo, monospace; font-weight: 600; }
  td .desc { color: var(--muted); font-size: 13px; margin-top: 2px; }
  .drawer-bg { position: fixed; inset: 0; background: #0006; z-index: 10; }
  .drawer { position: fixed; top: 0; right: 0; bottom: 0; width: min(560px, 100vw); background: var(--panel); z-index: 11; overflow: auto; padding: 24px 26px; border-left: 1px solid var(--line); box-shadow: -8px 0 30px #0003; }
  .drawer h2 { margin-top: 22px; font-size: 14px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .drawer .close { float: right; }
  .kv { display: grid; grid-template-columns: 120px 1fr; gap: 6px 12px; font-size: 13px; }
  .kv div:nth-child(odd) { color: var(--muted); }
  pre { white-space: pre-wrap; word-break: break-word; font-size: 12px; background: var(--bg); padding: 10px; border-radius: 8px; max-height: 280px; overflow: auto; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin: 10px 0; }
  label { margin-right: 12px; }
  .callout { border-radius: 10px; padding: 10px 14px; margin: 12px 0; background: var(--warn-bg); color: var(--warn); }
  .callout.info { background: var(--write-bg); color: var(--write); }
  .tray { position: fixed; left: 232px; right: 0; bottom: 0; background: var(--panel); border-top: 1px solid var(--line); padding: 12px 36px; display: flex; align-items: center; gap: 14px; z-index: 5; box-shadow: 0 -6px 20px #0001; }
  .empty { text-align: center; padding: 40px; color: var(--muted); }
  .message { margin-top: 12px; }
  .digest { font-family: ui-monospace, Menlo, monospace; font-size: 12px; word-break: break-all; }
  @media (max-width: 820px) {
    .shell { grid-template-columns: 1fr; }
    .side { position: static; height: auto; padding: 10px; }
    .nav { display: flex; flex-wrap: wrap; gap: 4px; } .nav .sub, .nav .group { display: none; }
    main { padding: 18px 16px 120px; }
    .tray { left: 0; padding: 12px 16px; }
    td.hide-sm, th.hide-sm { display: none; }
    .seg { display: flex; flex-wrap: wrap; } .toolbar input[type=search] { min-width: 0; width: 100%; flex-basis: 100%; }
  }
</style>
</head>
<body>
<div class="shell">
  <aside class="side"><div class="brand">AI Trading Desk<small>rh-mcp 网关 · ainvest</small></div><nav class="nav" id="nav"></nav></aside>
  <main id="app"><p class="muted">加载中…</p></main>
</div>
<div id="tray"></div>
<div id="drawer"></div>
<script src="/app.js" type="module"></script>
</body>
</html>`;

const shared = [canonicalJson, b64urlEncode, b64urlDecode, sha256, challengeFor, recommendReview, liveOrderSigned]
  .map((fn) => fn.toString())
  .join("\n\n");

// Wrangler bundles with esbuild keepNames, which rewrites named inner
// functions of the shared helpers as __name(fn, "name"). Their source text is
// copied into the page, so the page needs the helper too.
export const APP_JS = `var __name = (fn) => fn;

${shared}

const app = document.getElementById("app");
const navEl = document.getElementById("nav");
const trayEl = document.getElementById("tray");
const drawerEl = document.getElementById("drawer");

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const child of children.flat(3)) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

// A slow page must not paint over the page the reader has moved on to.
let routeSeq = 0;
function renderFor(seq, ...children) {
  if (seq !== routeSeq) return;
  app.replaceChildren(...children.flat(3).filter((c) => c != null && c !== false));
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

// ---------------------------------------------------------------- state

const STATE = {
  read: { label: "只读开放", cls: "b-read", note: "默认开启。只读取数据，不改变账户里的任何东西。" },
  write: { label: "写入开放", cls: "b-write", note: "只改自选列表、保存的筛选等，不涉及交易。默认关闭：调用方还要在 Python API 里设置 allow_mutations=True。" },
  denied: { label: "禁用", cls: "b-denied", note: "网关拒绝调用。可以在这里重新开放（交易类除外）。" },
  locked: { label: "交易锁定", cls: "b-locked", note: "下单、撤单、行权等交易功能。永远禁用，网站和代码都不允许打开。" },
};
const TABS = [["all", "全部"], ["read", "只读开放"], ["write", "写入开放"], ["denied", "禁用"], ["locked", "交易锁定"]];

function stateOf(t) { return t.locked ? "locked" : t.state; }
function badge(state) { return el("span", { class: "badge " + STATE[state].cls }, STATE[state].label); }

let gatewayCache = null;
async function gateway(force) {
  if (!gatewayCache || force) gatewayCache = await api("/api/gateway");
  return gatewayCache;
}

// Staged permission changes survive navigation and reloads in this tab.
const staged = new Map(JSON.parse(sessionStorage.getItem("staged") || "[]"));
function saveStaged() {
  sessionStorage.setItem("staged", JSON.stringify([...staged]));
  renderTray();
  renderNav();
}

function firstSentence(text) {
  const t = String(text || "");
  for (let i = 0; i < t.length; i++) {
    if (".!?。".includes(t[i]) && (i + 1 === t.length || t[i + 1] === " ")) return t.slice(0, i + 1);
  }
  return t;
}

function shortDate(iso) { return iso ? String(iso).slice(0, 10) : "—"; }

// ---------------------------------------------------------------- shell

let currentRoute = "";
let navCounts = null;

function renderNav() {
  const r = currentRoute;
  const link = (href, icon, text, count, active) =>
    el("a", { href, class: active ? "active" : "" }, el("span", {}, icon), text, count != null ? el("span", { class: "count" }, count) : null);
  const c = navCounts;
  const tab = r.startsWith("#/tools") ? (r.split("/")[2] || "all") : "";
  navEl.replaceChildren(
    link("#/", "◎", "总览", null, r === "#/" || r === ""),
    el("div", { class: "group" }, "网关"),
    link("#/tools/all", "▦", "工具权限", c ? c.total : null, Boolean(tab)),
    el("div", { class: "sub" }, TABS.slice(1).map(([key, text]) =>
      link("#/tools/" + key, "", text, c ? c[key] : null, tab === key))),
    link("#/pending", "✎", "待提交改动", staged.size || null, r === "#/pending"),
    el("div", { class: "group" }, "审核"),
    link("#/reviews", "⚑", "新工具审核", c && c.pending ? c.pending : null, r.startsWith("#/review")),
    link("#/history", "☰", "审核记录", null, r === "#/history"),
    link("#/release", "⬆", "发布", null, r === "#/release"),
    el("div", { class: "group" }, "ainvest"),
    link("#/orders", "$", "实盘订单审批", c && c.orders ? c.orders : null, r.startsWith("#/order")),
    link("#/research", "✦", "研究检查", null, r === "#/research"),
    el("div", { class: "group" }, "账户"),
    link("#/settings", "⚙", "设置与 passkey", null, r === "#/settings"),
  );
}

function renderTray() {
  if (!staged.size || currentRoute === "#/pending") { trayEl.replaceChildren(); return; }
  trayEl.replaceChildren(el("div", { class: "tray" },
    el("span", { class: "badge b-warn" }, staged.size + " 项改动待提交"),
    el("span", { class: "muted" }, "改动只在你用 passkey 签名并在 GitHub 合并后生效。"),
    el("span", { style: "flex:1" }),
    el("button", { onclick: () => { staged.clear(); saveStaged(); route(); } }, "全部撤销"),
    el("button", { class: "primary", onclick: () => { location.hash = "#/pending"; } }, "查看并签名提交")));
}

function closeDrawer() { drawerEl.replaceChildren(); }

// ---------------------------------------------------------------- overview

async function showOverview() {
  const seq = routeSeq;
  const [g, { reviews }, { changes }] = await Promise.all([gateway(), api("/api/reviews"), api("/api/changes")]);
  const pending = reviews.filter((r) => r.state === "pending");
  const c = g.counts;
  const tile = (href, n, label, cls) => el("a", { class: "tile", href },
    el("span", { class: "badge " + cls }, label), el("div", { class: "n" }, n), el("div", { class: "label" }, "个工具"));
  renderFor(seq, 
    el("h1", {}, "总览"),
    el("p", { class: "sub-title" }, "rh-mcp 是你和 Robinhood 之间的只读网关：调用方只能用下面「开放」的工具，其余一律拒绝。"),
    el("div", { class: "tiles" },
      tile("#/tools/read", c.read, "只读开放", "b-read"),
      tile("#/tools/write", c.write, "写入开放（默认关闭）", "b-write"),
      tile("#/tools/denied", c.denied - c.locked, "禁用", "b-denied"),
      tile("#/tools/locked", c.locked, "交易锁定", "b-locked")),
    el("h2", {}, "当前生效的清单"),
    el("div", { class: "card kv" },
      el("div", {}, "清单版本"), el("div", {}, g.manifest_version),
      el("div", {}, "最近审核"), el("div", {}, shortDate(g.reviewed_at) + (g.reviewer ? "（" + g.reviewer + "）" : "")),
      el("div", {}, "工具总数"), el("div", {}, c.total + " 个（Robinhood 提供）"),
      el("div", {}, "digest"), el("div", { class: "digest" }, g.full_manifest_digest),
      el("div", {}, "来源"), el("div", {}, "GitHub main 分支上的已审核清单，最多延迟 5 分钟")),
    el("h2", {}, "需要你处理"),
    pending.length
      ? pending.map((r) => el("a", { class: "card", href: "#/review/" + r.id, style: "display:block;color:inherit" },
          el("span", { class: "badge b-warn" }, "待审核"), " Robinhood 有新变化：新增 " + r.added + " · 删除 " + r.removed + " · 需复核 " + r.needs_review,
          el("div", { class: "muted" }, "上传于 " + shortDate(r.uploaded_at))))
      : el("div", { class: "card muted" }, "没有待审核的 Robinhood 工具变化。"),
    staged.size ? el("div", { class: "callout" }, "你有 " + staged.size + " 项权限改动还没提交。", " ", el("a", { href: "#/pending" }, "去提交")) : null,
    el("h2", {}, "最近的权限修改"),
    changes.length
      ? historyTable(changes.slice(0, 5))
      : el("div", { class: "card muted" }, "还没有通过网站修改过权限。"),
  );
}

// ---------------------------------------------------------------- tools

async function showTools(tab) {
  const seq = routeSeq;
  const g = await gateway();
  const search = el("input", { type: "search", placeholder: "搜索工具名、说明或审核理由" });
  const onlyUsed = el("input", { type: "checkbox" });
  const tbody = el("tbody");
  const counter = el("span", { class: "muted" });
  function paint() {
    const q = search.value.trim().toLowerCase();
    const rows = g.tools.filter((t) =>
      (tab === "all" || stateOf(t) === tab) &&
      (!onlyUsed.checked || t.used_by.length) &&
      (!q || (t.name + " " + t.description + " " + t.rationale).toLowerCase().includes(q)));
    counter.textContent = rows.length + " 个";
    tbody.replaceChildren(...rows.map((t) => {
      const change = staged.get(t.name);
      return el("tr", { class: change ? "staged" : "", onclick: () => openTool(t) },
        el("td", {}, el("div", { class: "name" }, t.name), el("div", { class: "desc" }, firstSentence(t.description))),
        el("td", { class: "nw" }, badge(stateOf(t)),
          change ? el("div", { style: "margin-top:4px" }, el("span", { class: "badge b-warn" }, "待提交 → " + (change.disposition === "allowed" ? "开放" : "禁用"))) : null),
        el("td", { class: "hide-sm nw" }, t.mutates ? "写入" : "只读"),
        el("td", { class: "hide-sm nw" }, t.used_by.length ? el("span", { class: "badge b-write" }, t.used_by.join(", ")) : el("span", { class: "muted" }, "—")));
    }));
    if (!rows.length) tbody.replaceChildren(el("tr", {}, el("td", { colspan: "4", class: "empty" }, "没有符合条件的工具")));
  }
  search.addEventListener("input", paint);
  onlyUsed.addEventListener("change", paint);
  const title = tab === "all" ? "工具权限" : STATE[tab].label;
  renderFor(seq, 
    el("h1", {}, title),
    el("p", { class: "sub-title" }, tab === "all" ? "网关里每个 Robinhood 工具的当前权限。点一行查看详情或修改。" : STATE[tab].note),
    el("div", { class: "seg" }, TABS.map(([key, text]) =>
      el("button", { class: key === tab ? "on" : "", onclick: () => { location.hash = "#/tools/" + key; } }, text))),
    el("div", { class: "toolbar" }, search, el("label", {}, onlyUsed, " 只看 ainvest 在用的"), counter),
    el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "工具"), el("th", { class: "nw" }, "状态"), el("th", { class: "hide-sm nw" }, "类型"), el("th", { class: "hide-sm nw" }, "使用方"))),
      tbody),
  );
  paint();
}

function openTool(t) {
  const state = stateOf(t);
  const change = staged.get(t.name);
  const target = t.allowed ? "denied" : "allowed";
  const rationale = el("textarea", { placeholder: target === "denied" ? "为什么禁用（至少 20 个字符）" : "为什么开放（至少 20 个字符）" });
  if (change) rationale.value = change.rationale;
  const msg = el("div", { class: "message" });
  function stage() {
    if (rationale.value.trim().length < 20) { msg.replaceChildren(el("div", { class: "warn" }, "请写至少 20 个字符的理由。")); return; }
    staged.set(t.name, { disposition: target, rationale: rationale.value.trim() });
    saveStaged(); closeDrawer(); route();
  }
  function unstage() { staged.delete(t.name); saveStaged(); closeDrawer(); route(); }
  const action = state === "locked"
    ? el("div", { class: "callout" }, "这是交易类工具，永远禁用，不能在这里开放。")
    : el("div", {},
        t.allowed && t.used_by.length ? el("div", { class: "callout" }, "ainvest 正在使用这个工具。禁用后 ainvest 的对应功能会失效。") : null,
        !t.allowed && t.mutates ? el("div", { class: "callout info" }, "这是写入类工具。开放后，调用方仍需设置 allow_mutations=True 才能使用。") : null,
        rationale,
        el("div", { class: "row" },
          el("button", { class: target === "denied" ? "danger" : "primary", onclick: stage }, change ? "更新待提交改动" : (target === "denied" ? "加入待提交：禁用" : "加入待提交：开放")),
          change ? el("button", { onclick: unstage }, "撤销这项改动") : null),
        msg);
  drawerEl.replaceChildren(
    el("div", { class: "drawer-bg", onclick: closeDrawer }),
    el("div", { class: "drawer" },
      el("button", { class: "close", onclick: closeDrawer }, "关闭"),
      el("h1", { style: "font-family:ui-monospace,Menlo,monospace;font-size:18px" }, t.name),
      el("div", { class: "row" }, badge(state), el("span", { class: "badge " + (t.mutates ? "b-write" : "b-read") }, t.mutates ? "写入类" : "只读类"),
        t.used_by.map((u) => el("span", { class: "badge b-write" }, "使用方：" + u))),
      el("h2", {}, "它做什么"),
      el("p", {}, t.description || "（无说明）"),
      el("h2", {}, "审核理由"),
      el("p", {}, t.rationale),
      el("h2", {}, "参数"),
      t.arguments.length ? el("div", {}, t.arguments.map((a) => el("span", { class: "tag" }, a.name + (a.required ? " *" : "")))) : el("p", { class: "muted" }, "无参数"),
      el("p", { class: "muted" }, "* 为必填。Robinhood 标注只读：" + (t.read_only_hint ? "是" : "否") + (t.provider_name !== t.name ? "。Robinhood 名：" + t.provider_name : "")),
      el("h2", {}, "修改权限"),
      action));
}

// ---------------------------------------------------------------- pending

function newChangeId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function signWithPasskey(payload, config) {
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
  return {
    credential_id: b64urlEncode(credential.rawId),
    authenticator_data: b64urlEncode(credential.response.authenticatorData),
    client_data_json: b64urlEncode(credential.response.clientDataJSON),
    signature: b64urlEncode(credential.response.signature),
  };
}

async function showPending() {
  const seq = routeSeq;
  const [g, config] = await Promise.all([gateway(true), api("/api/config")]);
  const byName = new Map(g.tools.map((t) => [t.name, t]));
  const msg = el("div", { class: "message" });
  for (const [name, c] of staged) {
    const t = byName.get(name);
    if (!t || (c.disposition === "allowed") === t.allowed) staged.delete(name);
  }
  sessionStorage.setItem("staged", JSON.stringify([...staged]));
  async function submit(button) {
    button.disabled = true;
    msg.replaceChildren(el("div", { class: "muted" }, "请用 passkey 确认…"));
    const payload = {
      kind: "permission_change",
      change_id: newChangeId(),
      base_manifest_digest: g.full_manifest_digest,
      changes: Object.fromEntries([...staged].sort().map(([n, c]) => [n, { disposition: c.disposition, rationale: c.rationale }])),
    };
    try {
      const assertion = await signWithPasskey(payload, config);
      const result = await api("/api/changes", { method: "POST", body: JSON.stringify({ signed: payload, assertion }) });
      staged.clear(); saveStaged();
      renderFor(seq, 
        el("h1", {}, "已签名提交"),
        el("div", { class: "card" },
          el("p", {}, result.dispatched
            ? "GitHub Actions 正在验证签名并开 PR（编号 " + result.id + "），测试通过后自动合并并发布新版本，ainvest 随后自动跟进。"
            : "已签名保存，但通知 GitHub 失败：" + result.error + "。可以在「审核记录」里重试。"),
          el("p", {}, el("a", { href: "https://github.com/likefudan/rh-mcp/pulls", target: "_blank", rel: "noopener" }, "打开 GitHub PR 列表 ↗"))));
    } catch (error) {
      button.disabled = false;
      const problems = error.body && error.body.problems;
      msg.replaceChildren(el("div", { class: "callout" }, "提交失败：" + error.message,
        problems ? el("ul", {}, problems.map((p) => el("li", {}, p))) : null));
    }
  }
  const rows = [...staged].map(([name, c]) => {
    const t = byName.get(name);
    return el("tr", {},
      el("td", {}, el("div", { class: "name" }, name)),
      el("td", {}, badge(stateOf(t)), " → ", badge(c.disposition === "allowed" ? (t.mutates ? "write" : "read") : "denied"),
        c.disposition === "denied" && t.used_by.length ? el("div", { class: "warn", style: "margin-top:4px" }, "⚠ ainvest 正在使用") : null),
      el("td", {}, c.rationale),
      el("td", {}, el("button", { onclick: () => { staged.delete(name); saveStaged(); showPending(); } }, "撤销")));
  });
  const submitButton = el("button", { class: "primary" }, "用 passkey 签名并提交");
  submitButton.addEventListener("click", () => submit(submitButton));
  renderFor(seq, 
    el("h1", {}, "待提交改动"),
    el("p", { class: "sub-title" }, "所有改动一起签一次名。签名后 GitHub 自动开 PR，测试通过就自动合并并发布新版本。"),
    staged.size
      ? [el("table", {},
          el("thead", {}, el("tr", {}, el("th", {}, "工具"), el("th", {}, "改动"), el("th", {}, "理由"), el("th", {}, ""))),
          el("tbody", {}, rows)),
        el("div", { class: "row", style: "margin-top:16px" }, submitButton, el("a", { href: "#/tools/all" }, "继续修改")),
        msg]
      : el("div", { class: "card empty" }, "没有待提交的改动。", el("div", {}, el("a", { href: "#/tools/all" }, "去工具权限页修改"))),
  );
}

// ---------------------------------------------------------------- reviews & history

const STATE_LABEL = { pending: "待审核", approved: "已批准" };
const CATEGORY_LABEL = {
  trading: "交易类（只能拒绝）", account_control: "账户控制", mutation: "写入类",
  evaluate: "计算/预览", read: "读取类", unknown: "无法识别",
};

async function showReviews() {
  const seq = routeSeq;
  const { reviews } = await api("/api/reviews");
  renderFor(seq, 
    el("h1", {}, "新工具审核"),
    el("p", { class: "sub-title" }, "Mac 每小时检查一次 Robinhood。发现新工具或已开放工具有变化时，会出现在这里等你决定。"),
    reviews.length
      ? reviews.map((r) =>
          el("a", { class: "card", href: "#/review/" + r.id, style: "display:block;color:inherit" },
            el("div", { class: "row", style: "margin:0" },
              el("span", { class: "badge " + (r.state === "pending" ? "b-warn" : "b-read") }, STATE_LABEL[r.state] || r.state),
              el("strong", { class: "digest" }, r.id)),
            el("div", { class: "muted" }, "新增 " + r.added + " · 删除 " + r.removed + " · 需复核 " + r.needs_review + " · 上传于 " + shortDate(r.uploaded_at)),
            r.dispatch_error ? el("div", { class: "warn" }, "触发 GitHub 失败：" + r.dispatch_error) : null))
      : el("div", { class: "card empty" }, "没有待审核的变化。Robinhood 有新工具时会自动出现在这里。"),
  );
}

function historyTable(changes) {
  return el("table", {},
    el("thead", {}, el("tr", {}, el("th", {}, "时间"), el("th", {}, "改动"), el("th", {}, "签名人"), el("th", {}, "状态"))),
    el("tbody", {}, changes.map((c) => el("tr", { style: "cursor:default" },
      el("td", {}, shortDate(c.approved_at)),
      el("td", {}, Object.entries(c.changes || {}).map(([n, d]) =>
        el("div", {}, el("span", { class: "name" }, n), " → ", d === "allowed" ? "开放" : "禁用"))),
      el("td", {}, c.approved_by || "—"),
      el("td", {}, c.dispatch_error
        ? [el("div", { class: "warn" }, "通知 GitHub 失败"), el("button", { onclick: async () => {
            const r = await api("/api/changes/" + c.id + "/dispatch", { method: "POST", body: "{}" });
            alert2(r.dispatched ? "已重新触发" : "仍然失败：" + r.error);
          } }, "重试")]
        : el("span", { class: "badge b-read" }, "已提交 GitHub"))))));
}

function alert2(text) { app.prepend(el("div", { class: "callout info" }, text)); }

async function showHistory() {
  const seq = routeSeq;
  const [{ changes }, { reviews }] = await Promise.all([api("/api/changes"), api("/api/reviews")]);
  const decided = reviews.filter((r) => r.state !== "pending");
  renderFor(seq, 
    el("h1", {}, "审核记录"),
    el("p", { class: "sub-title" }, "网站上签过名的所有决定。完整记录（含签名）也保存在仓库的 manifest-reviews/ 目录里。"),
    el("h2", {}, "权限修改"),
    changes.length ? historyTable(changes) : el("div", { class: "card muted" }, "还没有。"),
    el("h2", {}, "新工具审核"),
    decided.length
      ? decided.map((r) => el("a", { class: "card", href: "#/review/" + r.id, style: "display:block;color:inherit" },
          el("span", { class: "badge b-read" }, "已批准"), " ", el("span", { class: "digest" }, r.id),
          el("div", { class: "muted" }, "批准于 " + shortDate(r.approved_at) + (r.approved_by ? "，签名人 " + r.approved_by : ""))))
      : el("div", { class: "card muted" }, "还没有。"),
  );
}

// ---------------------------------------------------------------- settings

async function showSettings() {
  const seq = routeSeq;
  const config = await api("/api/config");
  const output = el("pre");
  renderFor(seq, 
    el("h1", {}, "设置与 passkey"),
    el("p", { class: "sub-title" }, "网站本身由 Cloudflare Access 保护；每个批准还要用你登记的 passkey 签名，GitHub 上会再验证一次。"),
    el("div", { class: "card kv" },
      el("div", {}, "当前登录"), el("div", {}, config.reviewer),
      el("div", {}, "已登记 passkey"), el("div", {}, config.credential_ids.length + " 个"),
      el("div", {}, "签名域"), el("div", {}, config.rp_id)),
    el("h2", {}, "登记新的 passkey"),
    el("div", { class: "card" },
      el("p", {}, "比如换了新设备。生成后把下面的 JSON 发给 Claude，或者自己加进仓库 .github/reviewer-passkeys.json（走 PR），并同步到网站配置。那是公钥，可以公开。"),
      el("button", { class: "primary", onclick: async () => {
        try {
          const { registerPasskey } = await import("/register.js");
          output.textContent = JSON.stringify(await registerPasskey(config), null, 2);
        } catch (error) { output.textContent = "失败：" + error.message; }
      } }, "创建 passkey"),
      output),
  );
}

// ---------------------------------------------------------------- review page (new tools)

function schemaChangeList(changes) {
  return el("ul", {}, changes.map((c) =>
    el("li", { class: c.widening ? "warn" : "" },
      (c.widening ? "放宽 " : "") + (c.path || "(root)") + "：" + c.kind + (c.detail ? " — " + c.detail : ""))));
}

async function showReview(id) {
  const seq = routeSeq;
  const [{ bundle, status }, config] = await Promise.all([api("/api/reviews/" + id), api("/api/config")]);
  const decided = status?.state !== "pending";
  const decisions = { added: {}, removed: [], changed_allowed: {} };
  const message = el("div", { class: "message" });

  // One table, every row pre-filled with a recommendation (recommendReview,
  // lib.js). The reviewer changes only what they disagree with and signs once.
  const rec = recommendReview(bundle);
  const detailRow = (cols, ...content) => el("tr", { class: "detail" }, el("td", { colspan: String(cols) }, ...content));

  const addedRows = bundle.added.map((tool) => {
    const r = rec.added[tool.name];
    const d = (decisions.added[tool.name] = {
      capability: r.capability, disposition: r.disposition, mutates: r.mutates, rationale: r.rationale,
    });
    const trading = tool.category === "trading";
    const select = el("select", {}, el("option", { value: "denied" }, "拒绝"), el("option", { value: "allowed" }, "允许"));
    select.value = d.disposition;
    if (trading) select.options[1].disabled = true;
    select.disabled = decided;
    const mutates = el("input", { type: "checkbox" });
    mutates.checked = d.mutates;
    mutates.disabled = decided;
    mutates.addEventListener("change", () => { d.mutates = mutates.checked; });
    const rationale = el("textarea", { rows: "2", style: "width:100%;min-height:0" });
    rationale.value = d.rationale;
    rationale.disabled = decided;
    rationale.addEventListener("input", () => { d.rationale = rationale.value; });
    const row = el("tr", {},
      el("td", {}, el("div", { class: "name" }, tool.name),
        el("div", { class: "desc" }, "参数：" + (tool.inputs.join(", ") || "无"))),
      el("td", {}, el("span", { class: "tag" + (trading ? " trading" : "") }, CATEGORY_LABEL[tool.category] || tool.category),
        tool.flags.map((f) => el("span", { class: "tag" }, f))),
      el("td", {}, r.reason_zh),
      el("td", { class: "nw" }, select, el("div", {}, el("label", { class: "muted" }, mutates, " mutates"))));
    const mark = () => row.classList.toggle("staged", d.disposition !== r.disposition);
    select.addEventListener("change", () => { d.disposition = select.value; mark(); });
    return [row, detailRow(4,
      el("details", {}, el("summary", {}, "详情：理由（写入 manifest）、描述、schema"),
        rationale,
        el("div", { class: "muted" }, tool.category_note),
        el("ul", {}, tool.reasons.map((x) => el("li", {}, x))),
        el("div", {}, "注解：" + JSON.stringify(tool.annotations)),
        el("div", {}, "provider 描述（不可信文本）："), el("pre", {}, tool.description || "(无)"),
        el("pre", {}, JSON.stringify(tool.input_schema, null, 2))))];
  });
  const addedTable = el("table", {},
    el("thead", {}, el("tr", {}, el("th", {}, "工具"), el("th", {}, "类别 / 风险"), el("th", {}, "推荐理由"), el("th", { class: "nw" }, "决定"))),
    el("tbody", {}, addedRows.flat()));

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

  const reviewChanges = bundle.changed.filter((c) => c.needs_review);
  const otherChanges = bundle.changed.filter((c) => !c.needs_review);
  const changeDetail = (change) => {
    const parts = [];
    change.risk.forEach((x) => parts.push(el("div", { class: "warn" }, x)));
    if (change.input_changes.length) parts.push(el("div", {}, "输入 schema："), schemaChangeList(change.input_changes));
    if (change.output_changes.length) parts.push(el("div", {}, "输出 schema："), schemaChangeList(change.output_changes));
    if (change.annotation_changes.length) parts.push(el("div", {}, "注解：" + change.annotation_changes.join("; ")));
    if (change.description_changed) parts.push(el("div", { class: "muted" }, "描述文字有变化"));
    return parts;
  };
  const changedRows = reviewChanges.map((change) => {
    const r = rec.changed_allowed[change.name];
    const d = (decisions.changed_allowed[change.name] = { action: r.action, rationale: r.rationale });
    const select = el("select", {}, el("option", { value: "keep" }, "保持允许"), el("option", { value: "deny" }, "改为拒绝"));
    select.value = d.action;
    select.disabled = decided;
    const rationale = el("textarea", { rows: "2", style: "width:100%;min-height:0" });
    rationale.value = d.rationale;
    rationale.disabled = decided;
    rationale.addEventListener("input", () => { d.rationale = rationale.value; });
    const widened = change.input_changes.filter((c) => c.widening).map((c) => (c.path || "(root)") + " " + c.kind);
    const row = el("tr", {},
      el("td", {}, el("div", { class: "name" }, change.name), el("div", { class: "desc" }, widened.join("; "))),
      el("td", {}, r.reason_zh),
      el("td", { class: "nw" }, select));
    select.addEventListener("change", () => { d.action = select.value; row.classList.toggle("staged", d.action !== r.action); });
    return [row, detailRow(3, el("details", {}, el("summary", {}, "详情：理由（写入 manifest）和 schema 变化"), rationale, ...changeDetail(change)))];
  });
  const changedTable = el("table", {},
    el("thead", {}, el("tr", {}, el("th", {}, "工具"), el("th", {}, "推荐理由"), el("th", { class: "nw" }, "决定"))),
    el("tbody", {}, changedRows.flat()));
  const otherList = el("details", {}, el("summary", {}, "其余 " + otherChanges.length + " 个已审核工具只是描述或 schema 有变化，原决定自动沿用（展开查看）"),
    otherChanges.map((change) => el("div", { class: "card" }, el("h3", {}, change.name + "（" + change.disposition + "）"), ...changeDetail(change))));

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

  renderFor(seq, 
    el("p", {}, el("a", { href: "#/reviews" }, "← 全部变更")),
    el("h1", {}, "审核 " + id),
    el("div", { class: "muted" }, "基线 manifest " + bundle.base_manifest_version + " · 工具 " + bundle.prior_count + " → " + bundle.observed_count + " · 观测于 " + bundle.observed_at),
    el("p", { class: "muted" }, "分类和风险标记是启发式建议，所有新工具默认拒绝；交易类工具不能允许。提交时会用你的 passkey 对这些决定签名，GitHub 上会再验证一遍。"),
    decided ? el("p", { class: "ok" }, "这次变更已经由 " + (status.approved_by || "") + " 批准。") : null,
    decided ? null : el("div", { class: "callout info" },
      "每一行都已按推荐填好：新工具全部拒绝（默认拒绝，以后需要可在工具页单独开放），参数变宽的已允许读取保持允许。只改你不同意的行（改过的行左侧会标黄），然后在页底签名一次。"),
    bundle.added.length ? [el("h2", {}, "新增工具（" + bundle.added.length + "）"), addedTable] : null,
    bundle.removed.length ? [el("h2", {}, "删除的工具（" + bundle.removed.length + "）"), removedCards] : null,
    reviewChanges.length ? [el("h2", {}, "需复核的已允许工具（" + reviewChanges.length + "）"), changedTable] : null,
    otherChanges.length ? otherList : null,
    decided
      ? (status.dispatch_error ? el("div", { class: "row" }, el("button", { onclick: retry }, "重试触发 GitHub")) : null)
      : el("div", { class: "row" }, el("button", { onclick: approve }, "按表中决定用 passkey 签名并批准")),
    message,
  );
}

// ---------------------------------------------------------------- research checks

const RESEARCH_MODES = [
  ["wiring", "连通检查", "1 个用例，预算上限 0.50 美元"],
  ["suite", "完整用例集", "7 个用例，预算上限 5 美元"],
];
const RUN_STATE = { approved: "已签名", dispatched: "运行中", finished: "已完成" };

const REPORT_SHOWN = ["symbol", "as_of", "thesis", "evidence", "quality_flags", "market", "research_id", "schema_version"];

function textList(title, items) {
  const list = Array.isArray(items) ? items.filter((x) => x != null && String(x).trim()) : [];
  if (!list.length) return null;
  return el("div", { style: "margin-top:8px" }, el("strong", {}, title), el("ul", {}, list.map((x) => el("li", {}, String(x)))));
}

function keyValues(title, obj) {
  if (!obj || typeof obj !== "object") return null;
  const rows = Object.entries(obj).filter(([, v]) => v == null || typeof v !== "object");
  if (!rows.length) return null;
  return el("div", { style: "margin-top:8px" }, el("strong", {}, title),
    el("table", {}, el("tbody", {}, rows.map(([k, v]) => el("tr", {}, el("td", { class: "muted" }, k), el("td", {}, v == null ? "—" : String(v)))))));
}

function rawJson(title, value) {
  return el("details", { style: "margin-top:8px" }, el("summary", {}, title),
    el("pre", { style: "white-space:pre-wrap;font-size:12px" }, JSON.stringify(value, null, 2)));
}

// A case's research report: the ResearchPacket the model produced, if any.
function renderReport(c) {
  const r = c.report && typeof c.report === "object" ? c.report : null;
  const parts = [];
  if (c.reason) parts.push(el("div", { class: "callout info" }, "原因：" + String(c.reason)));
  if (!r) return parts.length ? el("div", {}, parts) : null;
  parts.push(el("div", {}, el("strong", {}, String(r.symbol || "")), " ",
    el("span", { class: "muted" }, r.as_of ? "截至 " + String(r.as_of) : "")));
  const t = r.thesis || {};
  parts.push(textList("看多理由", t.bull_case), textList("看空理由", t.bear_case), textList("风险", t.risks));
  const evidence = Array.isArray(r.evidence) ? r.evidence : [];
  if (evidence.length) {
    parts.push(el("div", { style: "margin-top:8px" }, el("strong", {}, "引用证据（" + evidence.length + "）"),
      el("table", {}, el("tbody", {}, evidence.map((e) => el("tr", {},
        el("td", {}, el("div", { class: "name" }, String(e.evidence_id || "")), el("div", { class: "muted" }, String(e.kind || ""))),
        el("td", {}, String(e.summary || ""),
          e.locator ? el("div", { class: "muted", style: "font-size:12px" },
            typeof e.locator === "object" ? JSON.stringify(e.locator) : String(e.locator)) : null)))))));
  }
  const flags = Array.isArray(r.quality_flags)
    ? r.quality_flags.map((f) => (f && typeof f === "object" ? JSON.stringify(f) : String(f))) : [];
  parts.push(textList("质量提示", flags));
  parts.push(keyValues("行情", r.market));
  const extra = Object.fromEntries(Object.entries(r).filter(([k]) => !REPORT_SHOWN.includes(k)));
  if (Object.keys(extra).length) parts.push(rawJson("其他字段", extra));
  parts.push(rawJson("完整报告 JSON", r));
  return el("div", {}, parts);
}

function researchCases(summary) {
  const cases = Array.isArray(summary && summary.cases) ? summary.cases : [];
  if (!cases.length) return null;
  return el("table", { style: "margin-top:8px" },
    el("thead", {}, el("tr", {}, el("th", {}, "用例"), el("th", {}, "结果"), el("th", {}, "错误码"), el("th", {}, "费用 (USD)"))),
    el("tbody", {}, cases.map((c) => {
      const report = renderReport(c);
      return [
        el("tr", {},
          el("td", {}, el("div", { class: "name" }, String(c.case_id || "—"))),
          el("td", {}, c.passed === true ? "✓ 通过" : c.passed === false ? "✗ 未通过" : String(c.status || "—")),
          el("td", {}, String(c.error_code || "")),
          el("td", {}, c.cost_usd != null ? String(c.cost_usd) : "—")),
        report ? el("tr", {}, el("td", { colspan: "4" }, el("details", {}, el("summary", {}, "查看研究报告"), report))) : null,
      ];
    })));
}

function researchRunCard(run, onRetry) {
  const summary = run.result && run.result.summary;
  const status = summary && summary.status ? String(summary.status) : (RUN_STATE[run.state] || run.state);
  return el("div", { class: "card" },
    el("div", { class: "row" },
      el("strong", {}, (RESEARCH_MODES.find(([k]) => k === run.mode) || [run.mode, run.mode])[1]),
      el("span", { class: "muted" }, run.id + " · " + String(run.approved_at || "").replace("T", " ").slice(0, 16) + " UTC"),
      el("span", { style: "margin-left:auto" }, status)),
    summary && summary.total_cost_usd != null ? el("div", { class: "muted" }, "总费用：" + summary.total_cost_usd + " 美元") : null,
    run.dispatch_error ? el("div", { class: "callout" }, "通知 GitHub 失败：" + run.dispatch_error, " ",
      el("button", { onclick: () => onRetry(run.id) }, "重试")) : null,
    researchCases(summary),
    run.run_url ? el("p", {}, el("a", { href: run.run_url, target: "_blank", rel: "noopener" }, "打开 GitHub 运行记录 ↗")) : null);
}

async function showResearch() {
  const seq = routeSeq;
  const [config, list] = await Promise.all([api("/api/config"), api("/api/research/runs")]);
  const msg = el("div", { class: "message" });
  let mode = "wiring";
  const choice = el("div", { class: "row" }, RESEARCH_MODES.map(([key, label, hint]) => {
    const input = el("input", { type: "radio", name: "mode", value: key });
    if (key === mode) input.checked = true;
    input.addEventListener("change", () => { mode = key; });
    return el("label", { class: "card", style: "flex:1;cursor:pointer" }, input, " ", el("strong", {}, label), el("div", { class: "muted" }, hint));
  }));
  async function retry(id) {
    try { await api("/api/research/runs/" + id + "/dispatch", { method: "POST" }); } catch (error) { alert2("重试失败：" + error.message); }
    if (seq === routeSeq) showResearch();
  }
  async function start(button) {
    button.disabled = true;
    msg.replaceChildren(el("div", { class: "muted" }, "请用 passkey 确认…"));
    const payload = {
      kind: "research_live_check",
      repo: "likefudan/ainvest",
      request_id: newChangeId(),
      mode,
      issued_at: new Date().toISOString().replace(/[.][0-9]+Z$/, "Z"),
    };
    try {
      const assertion = await signWithPasskey(payload, config);
      const result = await api("/api/research/runs", { method: "POST", body: JSON.stringify({ signed: payload, assertion }) });
      msg.replaceChildren(el("div", { class: "callout info" }, result.dispatched
        ? "已签名并启动（编号 " + result.id + "）。GitHub 会先核对签名，再运行检查，结果会回到这个页面。"
        : "已签名保存，但通知 GitHub 失败：" + result.error + "。可以在下面重试。"));
      setTimeout(() => { if (seq === routeSeq) showResearch(); }, 1500);
    } catch (error) {
      button.disabled = false;
      const problems = error.body && error.body.problems;
      msg.replaceChildren(el("div", { class: "callout" }, "启动失败：" + error.message,
        problems ? el("ul", {}, problems.map((p) => el("li", {}, p))) : null));
    }
  }
  const startButton = el("button", { class: "primary" }, "用 passkey 签名并启动");
  startButton.addEventListener("click", () => start(startButton));
  const refresh = el("button", { onclick: () => showResearch() }, "刷新");
  renderFor(seq,
    el("h1", {}, "ainvest 研究检查"),
    el("p", { class: "sub-title" }, "用真实 Claude 模型跑一次有预算上限的研究检查。每次都要你的 passkey 签名；GitHub 工作流会自己核对签名后才拿到 API 密钥。签名 15 分钟内有效。"),
    choice,
    el("div", { class: "row", style: "margin-top:12px" }, startButton),
    msg,
    el("div", { class: "row", style: "margin-top:24px" }, el("h2", { style: "margin:0" }, "运行记录"), refresh),
    list.runs.length ? list.runs.map((run) => researchRunCard(run, retry)) : el("div", { class: "card empty" }, "还没有运行过。"));
}

// ---------------------------------------------------------------- releases

const RELEASE_STATE = { approved: "已签名", dispatched: "已交给 GitHub" };

async function showRelease() {
  const seq = routeSeq;
  const [config, state, list] = await Promise.all([api("/api/config"), api("/api/release"), api("/api/releases")]);
  const msg = el("div", { class: "message" });
  const actions = "https://github.com/" + state.repo + "/actions";
  async function retry(id) {
    try { await api("/api/releases/" + id + "/dispatch", { method: "POST" }); } catch (error) { alert2("重试失败：" + error.message); }
    if (seq === routeSeq) showRelease();
  }
  async function start(button) {
    button.disabled = true;
    msg.replaceChildren(el("div", { class: "muted" }, "请用 passkey 确认…"));
    const payload = {
      kind: "release",
      repo: state.repo,
      request_id: newChangeId(),
      version: state.version,
      commit: state.commit,
      issued_at: new Date().toISOString().replace(/[.][0-9]+Z$/, "Z"),
    };
    try {
      const assertion = await signWithPasskey(payload, config);
      const result = await api("/api/releases", { method: "POST", body: JSON.stringify({ signed: payload, assertion }) });
      msg.replaceChildren(el("div", { class: "callout info" }, result.dispatched
        ? "已签名（编号 " + result.id + "）。GitHub 会先核对签名和提交，再打标签 v" + state.version + "，随后自动构建并发布。"
        : "已签名保存，但通知 GitHub 失败：" + result.error + "。可以在下面重试。",
        " ", el("a", { href: actions, target: "_blank", rel: "noopener" }, "查看 GitHub 运行 ↗")));
      setTimeout(() => { if (seq === routeSeq) showRelease(); }, 1500);
    } catch (error) {
      button.disabled = false;
      const problems = error.body && error.body.problems;
      msg.replaceChildren(el("div", { class: "callout" }, "发布失败：" + error.message,
        problems ? el("ul", {}, problems.map((p) => el("li", {}, p))) : null));
    }
  }
  const startButton = el("button", { class: "primary" }, "用 passkey 签名并发布 v" + state.version);
  startButton.addEventListener("click", () => start(startButton));
  const refresh = el("button", { onclick: () => showRelease() }, "刷新");
  renderFor(seq,
    el("h1", {}, "发布 rh-mcp"),
    el("p", { class: "sub-title" }, "发布就是在 main 的最新提交上打一个版本标签，之后的构建、签名证明和发布由 GitHub 自动完成。你的 passkey 签的是下面这个版本号和提交；GitHub 工作流会自己再核对签名、确认提交在 main 上且版本号一致，才会打标签。标签一旦打上不能改。签名 15 分钟内有效。"),
    el("div", { class: "card" },
      el("div", { class: "row" },
        el("strong", {}, "v" + state.version),
        el("span", { class: "muted" }, "上一个发布：" + (state.latest_release || "无")),
        el("span", { style: "margin-left:auto" }, state.tag_exists ? "已发布" : "尚未发布")),
      el("div", { class: "muted" }, "提交 " + state.commit.slice(0, 12) + " · " + String(state.committed_at || "").replace("T", " ").slice(0, 16) + " UTC"),
      el("div", {}, state.commit_message || ""),
      el("p", {}, el("a", { href: "https://github.com/" + state.repo + "/commit/" + state.commit, target: "_blank", rel: "noopener" }, "在 GitHub 上看这个提交 ↗")),
      state.notes ? el("pre", {}, state.notes) : el("div", { class: "callout" }, "更新日志里没有 v" + state.version + " 这一节，GitHub 会拒绝发布。")),
    state.tag_exists
      ? el("div", { class: "callout info" }, "main 上的版本 v" + state.version + " 已经发布过了。要发新版本，先合并一个提升版本号的改动。")
      : el("div", { class: "row", style: "margin-top:12px" }, startButton),
    msg,
    el("div", { class: "row", style: "margin-top:24px" }, el("h2", { style: "margin:0" }, "发布记录"), refresh),
    list.releases.length
      ? list.releases.map((r) => el("div", { class: "card" },
        el("div", { class: "row" },
          el("strong", {}, "v" + r.version),
          el("span", { class: "muted" }, r.id + " · " + String(r.approved_at || "").replace("T", " ").slice(0, 16) + " UTC · " + String(r.commit || "").slice(0, 12)),
          el("span", { style: "margin-left:auto" }, RELEASE_STATE[r.state] || r.state)),
        r.dispatch_error ? el("div", { class: "callout" }, "通知 GitHub 失败：" + r.dispatch_error, " ",
          el("button", { onclick: () => retry(r.id) }, "重试")) : null))
      : el("div", { class: "card empty" }, "还没有从这里发布过。"));
}

// ---------------------------------------------------------------- live orders

const ORDER_STATE = { pending: "等你批准", approved: "已批准", rejected: "已拒绝" };
const SIDE_LABEL = { BUY: "买入", SELL: "卖出" };

function orderTime(iso) { return String(iso || "").replace("T", " ").slice(0, 16) + " UTC"; }

async function showOrders() {
  const seq = routeSeq;
  const list = await api("/api/live-orders");
  renderFor(seq,
    el("h1", {}, "实盘订单审批"),
    el("p", { class: "sub-title" }, "ainvest 在 Mac 上生成的实盘订单，每一单都要你用 passkey 批准才会提交。你的签名只覆盖页面上这一单的内容和编号；Mac 会自己核对签名、订单哈希和有效期，并在提交前重新做一遍风控。拒绝或过期，这一单作废。"),
    list.orders.length
      ? list.orders.map((o) => el("a", { href: "#/order/" + o.id, class: "card", style: "display:block;color:inherit;text-decoration:none" },
        el("div", { class: "row" },
          el("strong", {}, (SIDE_LABEL[o.side] || o.side) + " " + o.symbol),
          el("span", {}, o.quantity + " 股 · 限价 " + o.limit_price + " · 最多 " + o.maximum_notional),
          el("span", { style: "margin-left:auto" }, o.expired ? "已过期" : (ORDER_STATE[o.state] || o.state))),
        el("div", { class: "muted" }, "提交于 " + orderTime(o.published_at) + " · 有效至 " + orderTime(o.expires_at))))
      : el("div", { class: "card empty" }, "还没有实盘订单。"));
}

async function showOrder(id) {
  const seq = routeSeq;
  const [config, data] = await Promise.all([api("/api/config"), api("/api/live-orders/" + id)]);
  const r = data.request;
  const o = r.order;
  const status = data.status || {};
  const expired = Date.parse(r.expires_at) <= Date.now();
  const msg = el("div", { class: "message" });
  async function decide(decision, button) {
    button.disabled = true;
    msg.replaceChildren(el("div", { class: "muted" }, "请用 passkey 确认…"));
    try {
      const assertion = await signWithPasskey(liveOrderSigned(r, decision), config);
      await api("/api/live-orders/" + id + "/decide", { method: "POST", body: JSON.stringify({ decision, assertion }) });
      msg.replaceChildren(el("div", { class: "callout info" }, decision === "approve"
        ? "已批准。Mac 下一次检查时会核对签名、重新跑风控，通过才提交。"
        : "已拒绝，这一单不会提交。"));
      setTimeout(() => { if (seq === routeSeq) showOrder(id); }, 1500);
    } catch (error) {
      button.disabled = false;
      msg.replaceChildren(el("div", { class: "callout" }, "没有保存：" + error.message));
    }
  }
  const approve = el("button", { class: "primary" }, "用 passkey 批准这一单");
  approve.addEventListener("click", () => decide("approve", approve));
  const reject = el("button", {}, "用 passkey 拒绝");
  reject.addEventListener("click", () => decide("reject", reject));
  const rows = [
    ["方向", SIDE_LABEL[o.side] || o.side], ["股票", o.symbol + "（" + o.instrument_id + "）"],
    ["数量", o.quantity], ["类型", o.order_type + " · " + o.time_in_force], ["限价", o.limit_price + " " + o.currency],
    ["最多花费", o.maximum_notional + " " + o.currency], ["策略", o.strategy + " " + o.strategy_version],
    ["审批有效至", orderTime(r.expires_at)], ["提案编号", r.proposal_id], ["订单哈希", r.order_hash],
  ];
  renderFor(seq,
    el("p", {}, el("a", { href: "#/orders" }, "← 实盘订单")),
    el("h1", {}, (SIDE_LABEL[o.side] || o.side) + " " + o.symbol + " · " + o.quantity + " 股"),
    el("div", { class: "callout" }, "这是实盘订单：批准后会在真实账户提交当日限价单。"),
    el("div", { class: "card" }, el("table", {}, el("tbody", {}, rows.map(([k, v]) => el("tr", {}, el("th", {}, k), el("td", {}, v)))))),
    Object.keys(r.context || {}).length
      ? el("div", { class: "card" }, el("h2", {}, "依据"), Object.entries(r.context).map(([k, v]) => el("p", {}, el("strong", {}, k + "："), v)))
      : null,
    status.state !== "pending"
      ? el("div", { class: "callout info" }, (ORDER_STATE[status.state] || status.state) + (status.decided_at ? "，" + orderTime(status.decided_at) + "，" + (status.decided_by || "") : ""))
      : expired
        ? el("div", { class: "callout" }, "已过期，不能再批准。")
        : el("div", { class: "row", style: "margin-top:12px" }, approve, reject),
    msg);
}

// ---------------------------------------------------------------- router

async function route() {
  routeSeq += 1;
  currentRoute = location.hash || "#/";
  if (location.pathname === "/register") { history.replaceState(null, "", "/#/settings"); currentRoute = "#/settings"; }
  closeDrawer();
  renderNav();
  renderTray();
  try {
    const parts = currentRoute.split("/");
    if (currentRoute === "#/" ) await showOverview();
    else if (parts[1] === "tools") await showTools(TABS.some(([k]) => k === parts[2]) ? parts[2] : "all");
    else if (currentRoute === "#/pending") await showPending();
    else if (currentRoute === "#/reviews") await showReviews();
    else if (parts[1] === "review" && /^[0-9a-f]{16}$/.test(parts[2] || "")) await showReview(parts[2]);
    else if (currentRoute === "#/history") await showHistory();
    else if (currentRoute === "#/settings") await showSettings();
    else if (currentRoute === "#/research") await showResearch();
    else if (currentRoute === "#/release") await showRelease();
    else if (currentRoute === "#/orders") await showOrders();
    else if (parts[1] === "order" && /^[0-9a-f]{16}$/.test(parts[2] || "")) await showOrder(parts[2]);
    else await showOverview();
  } catch (error) {
    app.replaceChildren(el("div", { class: "callout" }, "出错了：" + error.message));
  }
  window.scrollTo(0, 0);
}

async function loadCounts() {
  try {
    const [g, { reviews }, { orders }] = await Promise.all([gateway(), api("/api/reviews"), api("/api/live-orders")]);
    const c = g.counts;
    navCounts = { total: c.total, read: c.read, write: c.write, denied: c.denied - c.locked, locked: c.locked,
      pending: reviews.filter((r) => r.state === "pending").length,
      orders: orders.filter((o) => o.state === "pending" && !o.expired).length };
    renderNav();
  } catch {}
}

document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
window.addEventListener("hashchange", route);
route();
loadCounts();
`;

export const REGISTER_JS = `${b64urlEncode.toString()}

export async function registerPasskey(config) {
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: config.rp_id, name: "AI Trading Desk" },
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
