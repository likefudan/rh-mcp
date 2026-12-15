# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Two things a consumer pins, and they move independently

**The package version** covers the code: the public API, the error contract,
the envelope shape, the manifest *format*, and the `CredentialStore` protocol.

**The full-manifest digest** covers what the gateway is permitted to do. It is
published with every release below and in the release notes, and a consumer
supplies it through `GatewayConfig(expected_manifest_digest=...)`.

They move independently on purpose (DESIGN.md §6.2, §9). A manifest refresh
changes the digest without touching a line of code, and a code release can
leave the digest untouched. **A new digest is never inferred from a version
bump** — accepting one is a deliberate decision, which is the whole point of
the mechanism. Expect the digest to move more often than the version: the
provider's tool schemas change, and the first observed drift arrived within a
day of the first manifest being committed.

Manifest-only changes are recorded under `### Manifest` within the release
that carries them.

---

## [Unreleased]

## [0.6.0] — 2026-12-15

A minor release because it changes the enforcement path (DESIGN.md §12.5), and
this time it **relaxes** it. Not externally reviewed. It also carries the
reviewed manifest `2026.12.15` (below), with full-manifest digest
`sha256:909b7346e8b7a9c7837890d934fef798cb0e93a8552ce17d5554b0cc7434e3b0`, so a
consumer changes both pins. Robinhood's live surface no longer matches
`2026.12.13`: a gateway still pinned to it reports `not_ready`.

### Changed

- Trading floor: a plain read may declare and be called with filter-like order
  words. On 2026-12-15 Robinhood added `side` to `get_equity_orders`, to
  filter order history. The floor refused any tool with an argument named
  `side`, and no review can override the floor, so the owner's signed decision
  to keep that read produced a manifest that would not load, and the read
  would have been lost for good.

  The exemption is narrow. The name must start with `get_` or `list_` and
  contain nothing trading-shaped. Only `side`, `order_type`, `time_in_force`,
  `market_hours` and `position_effect` are exempt. Anything that sizes, prices
  or routes an order (`quantity`, `dollar_amount`, `limit_price`,
  `stop_price`, `trail_*`, `legs`, `tax_lots`, `ref_id`, `allow_shorts`,
  `destination_account`, `source_account`) is refused on every name as
  before, including beside a filter.

  What is given up: a provider tool named like a read that trades from a
  `side` alone would no longer be stopped by the floor. It would still need
  the owner to allow it in a review.
- Review tooling shows such a read with `ALLOWED_READ_GAINED_FILTER_ARGUMENTS`
  (or `ORDER_WORD_FILTER` on a new tool) instead of
  `ALLOWED_GAINED_ORDER_ARGUMENTS`, so the page recommends keeping it while
  still naming the word.

### Added

- A release can be requested on the review site instead of by pushing the tag
  from the owner's machine. The "发布" page shows the head of `main`, the
  version it declares and its changelog section; the owner signs
  `{version, commit}` with a passkey. `.github/workflows/release-tag.yml`
  fetches the request over GitHub OIDC and `scripts/release_approval.py`
  refuses it unless the signature verifies against
  `.github/reviewer-passkeys.json` on `main`, the request is recent and names
  this repository, the commit is on `main`, declares the signed version and
  has a changelog section for it, and the version is newer than every
  existing release. Only then does the release App create the annotated tag;
  `release.yml` is unchanged and still builds, tests, attests and publishes
  from the tag.

  What changes in the trust model: the passkey, which until now could decide
  tool permissions, can also decide when code already merged to `main` is
  released. It cannot put code on `main`, choose a commit that is not there,
  or move a tag. Pushing an annotated tag by hand still works.

### Manifest

#### `2026.12.15` — `get_equity_orders` gained history filters and stays allowed

Digest: `sha256:909b7346e8b7a9c7837890d934fef798cb0e93a8552ce17d5554b0cc7434e3b0`

Reviewed in the browser and passkey-signed by the owner (web review
`cca6b43d34b4c761`, `manifest-reviews/cca6b43d34b4c761.md`). The tool set is
unchanged at 104: 46 allowed, 58 denied. No disposition moved.

- `get_equity_orders` (allowed read): the provider added `limit`, `side` and
  `states` and removed `state`. All three filter or page order history. The
  owner kept the read; see the trading-floor change above for why `side` no
  longer blocks it. A caller that passed `state` must pass `states`.
- Six denied entries moved only in their output schemas.

## [0.5.0] — 2026-12-13

A minor release because it changes the enforcement path (DESIGN.md §12.5): the
trading floor is new code between a caller and the provider. The public API
and the error contract are unchanged. It also carries the reviewed manifest
`2026.12.13` (below), with full-manifest digest
`sha256:0a3391bd8140a6b33a595488a57bca017a5c5a5aea26d53f0aa17a249bb0bbd4`, so a consumer changes
both pins. Robinhood's live surface no longer matches `2026.09.30`: a gateway
still pinned to it reports `not_ready` for every read.

**This release has not had an independent external review.** §12.4 asks for
one when enforcement-path code changes. The externally reviewed artifacts are
still only those recorded in §12 and `security-review/`; a consumer that needs
a reviewed artifact should not treat this one as covered.

### Security

- The Mac that holds the Robinhood credential is no longer a self-hosted
  Actions runner. A runner runs any workflow that names its label, from any
  branch, beside a credential that can trade. Discovery is now run by the
  LaunchAgent from the owner's own checkout
  (`manifest_automation.py observe-locally`); only the encrypted candidate and
  a safe summary reach GitHub, on a short-lived `observation/<id>` branch, and
  every job of `manifest-refresh.yml` is GitHub-hosted. The review site
  accepts GitHub OIDC tokens from GitHub-hosted runners only, and the
  classified review is uploaded by the hosted job, not by the Mac.
- `auto-release.yml` runs on the push a merge makes on `main` instead of on
  the pull request's `closed` event, and its tagging job uses the
  `manifest-automation` environment, so the Release App key can also be kept
  where only `main` reads it.
- DESIGN.md §6.3 describes the automation that exists and states the trust
  order plainly: repository write access is the root of trust; the passkey
  defends against the review site, not against GitHub.
- Trading floor (`rh_mcp.trading_floor`): order-ticket argument names are now
  refused at any depth of the call arguments and of a declared input schema,
  not only at the top level, and a name that acts on a position without a
  `get_`/`list_` prefix (`buy`, `sell`, `close`, `roll`, `convert`, `redeem`)
  is refused like an order name.
- Review site: one passkey approval starts one research run (a run GitHub
  accepted is not dispatched again) and its result is written once; request
  bodies are limited in bytes while they are read; a GitHub OIDC token must
  also carry this repository's and owner's numeric ids.
- The jobs that mint the PR bot token run in the `manifest-automation`
  environment, so its key can be kept where only `main` reads it.
  `.github/CODEOWNERS` names the owner for workflows, scripts and the site.

### Added

- Web review site (`review-site/`, Cloudflare Worker for `trading.llmat.dev`):
  review new and changed tools in a browser behind Cloudflare Access, and sign
  the decisions with a passkey. `scripts/review_approval.py` verifies the
  WebAuthn signature against `.github/reviewer-passkeys.json` (empty until a
  passkey is registered, so nothing is accepted yet), re-applies every
  `tool_review.py` rule, and the `manifest-review-apply` workflow opens a PR
  that still needs the owner's GitHub approval.
- The classified review is uploaded to the site by the refresh workflow.

### Added

- `scripts/tool_review.py`: offline `report` / `worksheet` / `apply` for a
  changed provider tool set. Classifies every new tool (suggested category,
  risk flags, reasons; suggestion always `denied`), diffs every changed schema
  and marks widenings, and writes a reviewed manifest only from a complete,
  human-filled decision file. Trading-shaped tools cannot be allowed.
- On a `review_required` run the probe Mac leaves a private classified review,
  candidate and worksheet under
  `~/Library/Application Support/rh-mcp/pending-review/`.
- `rh_mcp.trading_floor`: a manifest-independent refusal of order-, exercise-
  and transfer-shaped tool names and order-ticket arguments, enforced in the
  private session's `call_tool` and at manifest load.

### Changed

- An already-allowed tool whose input widened, gained an order-ticket argument,
  lost `readOnlyHint` or gained `destructiveHint` now routes to human review
  instead of an auto-merging refresh (0.3.3 review, P2-2). Refresh PR bodies
  carry a structured schema diff.
- `mcp` floor raised to `>=2.2.0` (advisories fixed in 2.2.0); lock moves to
  `mcp`/`mcp-types` 2.3.0. Full suite and every security-review suite pass on it.
- The hosted review upload sends its own `User-Agent`: Cloudflare's Browser
  Integrity Check refused urllib's default with 403 before the Worker saw it,
  so every upload had failed silently. The review page shows one table with a
  pre-filled, editable recommendation per row.

### Manifest

#### `2026.12.13` — 28 additions, all denied; 7 allowed reads widened and kept

Digest: `sha256:0a3391bd8140a6b33a595488a57bca017a5c5a5aea26d53f0aa17a249bb0bbd4`

Reviewed in the browser and passkey-signed by the owner (web review
`af74fcef44d07562`, `manifest-reviews/af74fcef44d07562.md`). The provider
surface grew from 76 to 104 tools; none disappeared.

- All 28 new tools are `denied`: advanced (OCO) order place / review / cancel
  and `decline_trade_approval` (trading-shaped, never allowed; the
  `place_advanced_order` description asks agents to skip confirmation and is
  quoted nowhere), four banking and credit-card reads, nine Legend chart
  writes, and ten reads no consumer uses (advanced orders, trade approvals,
  Legend charts and indicators).
- Seven already-allowed reads gained optional inputs and were kept allowed
  after review: `get_earnings_calendar` (`end_date`, `symbols`),
  `get_equity_orders` and `get_option_orders` (`agent_initiated`,
  `state_group`, `updated_at_gte`), `get_equity_positions` (`nonzero`),
  `get_equity_technical_indicators` (`symbols`; `symbol` no longer required),
  `get_index_quotes` (`symbols`; `instrument_ids` no longer required) and
  `get_pnl_trade_history` (`asset_classes`). No order-ticket argument, no
  annotation change.
- 40 other tools changed only schema detail or description text; their
  decisions carry forward. The allowed surface is still exactly 35 reads plus
  11 non-trading mutations; 58 tools are denied.

## [0.4.4] — 2026-09-30

### Manifest

#### `2026.09.30` — reviewed provider replacement, additions default-denied

Two consecutive owner-assisted discovery runs returned the same stable
76-tool provider surface after removing only the observation timestamp. The
provider withdrew `get_equity_news` and added four read-shaped tools:
`get_equity_analyst_ratings`, `get_politician_trades`,
`get_scanner_datapoints`, and `preview_scan`.

The removed tool no longer has a manifest entry. All four additions are
explicitly `denied` / `mutates: false`: their schemas are recorded for drift
detection, but no consumer gains a callable capability. Every reviewer
decision for the 72 tools retained from `0.4.3` is unchanged. The allowed
surface is now exactly 35 reads plus 11 non-trading mutations; the denied
surface is 30 tools.

The provider also changed schemas or metadata on existing tools. The only
constraint changes to allowed outputs are an added account option-level field
and removal of optional pagination cursors from option-chain and popular-
watchlist results. Other allowed changes are explanatory text. Existing
denied crypto schemas are recorded but remain unreachable through the gateway.

Manifest version: `2026.09.30`

Provider-surface digest:

```
sha256:d28615cb6b6889a747d1501bd7ed44af068e05cbd624a7a2a999c7c369704aa3
```

Full-manifest digest:

```
sha256:b73100b38148174065064f6eced9040833900162de344a6d0eaa4c3bbbfff68d
```

This tool-set replacement triggers DESIGN §12.4: exact source and release
artifacts require review before consumers pin them.

## [0.4.3] — 2026-09-06

### Manifest

#### `2026.09.06` — reviewed crypto and alert tools, default-denied

Two consecutive owner-assisted discovery runs returned the same stable
73-tool provider surface after removing only the observation timestamp. The
guarded refresh correctly refused the 14-tool expansion because no prior
review decisions existed.

All 14 new tools are explicitly denied. `place_crypto_order` and
`cancel_crypto_order` mutate live trading state; four alert operations mutate
persistent provider state; `preview_crypto_order` is non-mutating but remains
part of an unneeded trading workflow; and seven crypto/alert reads are not
required by a current consumer. Their complete schemas and annotations are
recorded for drift detection, not permission. Three existing tools changed
description metadata only; their schemas and reviewer decisions are unchanged.

The allowed surface remains exactly 36 reads plus 11 non-trading mutations.
The denied surface is now 26 tools, and every new tool remains fail-closed.

Manifest version: `2026.09.06`

Provider-surface digest:

```
sha256:cccffe9fd1fbbe715aa49ba07878e3a807f84323f1cb0d34ba79ba9a592fb5b3
```

Full-manifest digest:

```
sha256:83174a2c7446f0cd4d5ab15003bbdb6ebfd9d73cfd35e961537b98d3145ca696
```

This tool-set expansion triggers DESIGN §12.4: the exact source and release
artifacts require fresh independent review before consumers pin them.

## [0.4.2] — 2026-08-30

### Manifest

#### `2026.08.30` — reviewed SEC filing tools, default-denied

**Reviewed four new read-shaped tools.** Two consecutive owner-assisted
discoveries returned the same stable 59-tool provider surface after removing
only the observation timestamp. The guarded refresh tool correctly refused to
carry permissions forward because no prior decision existed for:

- `get_sec_filing_index` — list public SEC filing metadata for a ticker;
- `get_sec_filing` — read a filing table of contents or one section;
- `get_sec_filing_facts` — read selected GAAP facts from up to three filings;
- `get_sec_filing_facts_catalog` — list GAAP concepts, periods, and dimensions.

All four entries are explicitly `denied` / `mutates: false`. Their complete
input schemas accept only ticker, filing, form/date, section, concept, and
pagination selectors. None accepts an account, order, cash, position,
watchlist, or scan field; invocation changes no provider state. Filing text,
facts, identifiers, concepts, and pagination values are untrusted provider
data and grant no authority to invoke another capability. The provider's
`readOnlyHint: true` annotations were treated as evidence, never authority.
No current consumer requires these tools, so a provider drift recovery does
not silently widen the gateway permission surface. A future consumer can move
one only through a separate permission review.

The prior 55 entries are unchanged in every provider-derived and
reviewer-decision field. The allowed split remains 36 reads and 11 non-trading
mutations; the denied set is the same 8 trading/simulation tools plus these 4
known SEC reads.

Manifest version: `2026.08.30`

Provider-surface digest:

```
sha256:17498a0411466fcfb475e0cfb160f145df38702c2aee13224b0b3ae5340b1e96
```

Full-manifest digest:

```
sha256:895dcec0faa7d7c69fbd8ebb5c550faf9e295911a896d4064f5bacc05cfa6766
```

This tool-set expansion triggers DESIGN §12.4: the exact source and eventual
release artifacts require fresh independent review before consumers pin them.

## [0.4.1] — 2026-08-28

### Manifest

#### `2026.08.28` — reviewed provider tool-set expansion

**Reviewed one new read capability.** Owner-assisted discovery observed a
stable 55-tool provider surface and the guarded refresh tool refused to carry
permissions forward because `get_equity_news` had no prior decision.

The reviewed entry is `allowed` / `mutates: false`. It accepts a ticker plus
optional bounded `limit` and pagination `cursor`, and returns
publisher-attributed news articles. It has no account, order, cash, position,
watchlist, or scan input and changes no provider state. Article text is
untrusted provider data and grants no authority to invoke another capability;
the provider's `readOnlyHint` was treated as evidence, never authority.

The other 54 entries are byte-for-byte unchanged in all provider-derived and
reviewer-decision fields. The resulting split is 36 reads, 11 non-trading
mutations, and the same 8 denied trading/simulation tools.

Manifest version: `2026.08.28`

Provider-surface digest:

```
sha256:248d19ef99bd22e0f7608e4e517358a3c83d9fa91f59c9c765c4bf0f750007c3
```

Full-manifest digest:

```
sha256:fac895203bceae45187d1eca38b79884f15414e2ffeb28930aa588d9ada8d8f1
```

This tool-set expansion triggers DESIGN §12.4: the exact source and eventual
release artifacts require fresh independent review before consumers pin them.

## [0.4.0] — 2026-08-27

### Security

**`mutates` now decides something.** It was declared in every manifest entry,
type-checked at load, and reported to callers — and read by no branch that
permitted or refused anything. An external review of the released `v0.3.3`
artifact stated it plainly: writes were gated exactly as reads were, and
"confirm with the user first" was advice to the calling model, not a control.

`GatewayConfig.allow_mutations` is that branch, and it **defaults to False**.

**This is a breaking change.** A consumer upgrading from 0.3.3 without setting
`allow_mutations=True` loses all eleven allowed writes. That is the intended
direction for a package whose description begins "a default-deny Python Read
Gateway": the writes were reachable by default in every release before this
one.

It is deliberately a second control that does not live in the manifest. Every
other restraint here is one reviewed data file plus the digest a consumer pins
to it — the same review called that out as the finding worth acting on, not a
hole but a thinness: one enforced boundary with nothing behind it. A consumer
who wants reads only can now say so in code, and a widened or substituted
manifest does not reach a write while the flag is false.

`GatewayConfig.allow_mutations` is keyword-only and strictly `bool`, and both
of those were found by review rather than written correctly the first time.
Added as an ordinary field it landed second, ahead of `mode`, so the existing
positional call `GatewayConfig(digest, "development")` bound `"development"`
to the switch — truthy, gate open — while `mode` silently stayed
`"production"`. Untyped, it was read by a truthiness test, so `"false"`,
`"no"` and `"0"` — what a YAML, JSON, env or argparse layer hands over — all
opened it. Both failed open, and neither was visible to the suite: every
construction in this repository passes keywords and a real bool.

The check is at the gate as well as at the config boundary.
`preflight_read` is exported, and reached directly with the string `"false"`
it authorised the write — a control that holds only when approached through
one caller is a convention.

The CLI cannot enable mutations at all. `GatewayConfig.from_env` reads no
variable for the switch, so `rh-mcp read` on any of the eleven is refused with
no environment override.

`capabilities()` still reports the *reviewed disposition* in `allowed`, which
is now not the same as "this gateway will accept it". The key set of that
listing is part of what a consumer pins, so it is not made gateway-aware;
`allowed && !mutates` is the effective read permission under the default.

A refused write returns the same `CAPABILITY_DENIED` as an unknown name, and
the identical message. A distinct code would let a caller probe names and map
the write surface through the error channel without being allowed to call one.
`capabilities()` still reports `mutates` openly for callers that want to know.

**This requires a fresh external review before release.** DESIGN §12.4 lists
"any change to code on the enforcement path", and this is one. The v0.3.3
review does not carry forward (§12.3).

### Fixed

The `[0.3.3]` entry below said "every allowed write's input surface is pinned"
without saying where that control runs. `ALLOWED_WRITE_INPUT_SURFACES` and
`ALLOWED_READ_INPUT_SURFACES` live in `tests/`: they ship in the sdist, are
absent from the wheel, and execute in this repository's CI, never in a
consumer's process. They bound what can be released, not what a running
gateway will accept — the runtime control is the digest a consumer pins. The
same review raised this, and the distinction is worth stating where the claim
was made.


## [0.3.3] — 2026-08-25

**`0.3.1` and `0.3.2` were never tagged or published**, so this release carries
them. The comparison link below runs from `v0.3.0`, the last tag that exists.
Their own headings carry no comparison link at all, and cannot: a link needs a
tag on both sides, and neither version has one.

### Security

**Every allowed write's input surface is pinned.** `update_scan_config` widened
in the `2026.08.21` refresh — a provider-side schema change that broadened what
an allowed write accepts — and nothing in the suite caught it. The digest
guards did not, because a refresh reseals them by design; that is the case they
were never meant to cover. `ALLOWED_WRITE_INPUT_SURFACES` now pins all eleven
allowed writes by exact property set and required set, written as literals, and
asserts each declares `additionalProperties: false`.

The limit is worth stating precisely: **this pins property *names*, not the
schemas behind them.** Three mutations confirm the gap, each with all four
digest families resealed and every document pin rewritten — the state a real
refresh arrives in: loosening `sorting_direction.type` to
`["string","object","array"]`, dropping the `items` constraint on `columns`,
and replacing `columns` with `{}` all pass the full suite. `schema.py`
validates `type` and `items` at call time, so each genuinely widens what the
write accepts. Constraining the schemas is the next step and is not taken here:
a table of eleven full schemas moves whenever the provider edits a nested
description, which is the pressure that gets a check deleted.

### Added

**`security-review/0.3.3/`** — an in-project adversarial review of *source*,
carrying `INTERNAL_ADVERSARIAL_REVIEW_PASS_WITH_CONDITIONS`. It is deliberately
**not** an external released-artifact review and does not discharge §12.4. The
directory now holds three dossiers of two different kinds, and a guard asserts
the source review can never record `APPROVED_FOR_AINVEST_INTEGRATION` for
itself — that label belongs to `v0.2.0`.

### Manifest

#### `2026.08.22` — automated provider refresh candidate

```
sha256:df71febf46c1e594da56f7e0205357af091a5b1fc7726bdf05259cd53f289bdc
```

The provider tool set and every reviewed `capability`, `disposition`, `mutates`
and `rationale` decision are unchanged from `0.3.2`. Two consecutive
authenticated discoveries returned byte-equivalent tool payloads after the
observation timestamp was removed. Provider-derived schema or metadata moved
for `create_scan`, `get_accounts`, `get_scanner_filter_specs`, `run_scan`, `update_scan_config`, `update_scan_filters`.

The bot made no permission decision. Approval of the PR carrying this block is
the owner's review of the provider diff and authorizes the release coordinator
to merge, tag and publish this exact source.


## [0.3.2] — 2026-08-21

### Manifest

#### `2026.08.21` — automated provider refresh candidate

```
sha256:fe484a8b6c3ba7dad6ae2f462e41eb39f64349285012c92f672d341d75d2a30a
```

The provider tool set and every reviewed `capability`, `disposition`, `mutates`
and `rationale` decision are unchanged from `0.3.1`. Two consecutive
authenticated discoveries returned byte-equivalent tool payloads after the
observation timestamp was removed. Provider-derived schema or metadata moved
for `create_scan`, `get_accounts`, `get_earnings_calendar`, `get_earnings_results`, `get_equity_fundamentals`, `get_equity_historicals`, `get_equity_orders`, `get_equity_positions`, `get_equity_price_book`, `get_equity_quotes`, `get_equity_tax_lots`, `get_equity_technical_indicators`, `get_equity_tradability`, `get_financials`, `get_index_historicals`, `get_index_quotes`, `get_indexes`, `get_limited_margin_upgrade_info`, `get_option_chains`, `get_option_historicals`, `get_option_instruments`, `get_option_level_upgrade_info`, `get_option_orders`, `get_option_positions`, `get_option_quotes`, `get_option_watchlist`, `get_pnl_trade_history`, `get_popular_watchlists`, `get_portfolio`, `get_realized_pnl`, `get_scanner_filter_specs`, `get_scans`, `get_watchlist_items`, `get_watchlists`, `run_scan`, `search`, `update_scan_config`, `update_scan_filters`.

**Two of those 38 widened an allowed write, and the flat list above cannot
show it.** `create_scan` and `update_scan_config` are both `mutates: true`.
`create_scan` gained an optional `columns` array of display-column definitions,
on top of the `scan_id` the `2026-08-12` refresh added. `update_scan_config`
gained `columns` too — with REPLACE semantics over the scan's entire
extra-column set — and dropped `sorting_column` and `sorting_direction` from
`required`.

**The sentence that stood here said `create_scan` was the only one, and that
"every other moved entry is a description or a read schema".** That was false
when it was written. `create_scan` had a pinned property set and failed loudly;
`update_scan_config` had none and passed in silence, so the entry describes
what CI showed rather than what changed. Three of fifty-four entries were
pinned. All eleven allowed writes are pinned now, by property set, required
set, and `additionalProperties: false`, and `update_scan_config`'s rationale —
which still claimed it overwrote two named fields and nothing else — has been
corrected to describe the tool the manifest actually authorises.

The corrected rationale is purely descriptive, and briefly was not. A first
version narrated its own correction, quoting the sentence it replaced. That
tripped the 0.3.3 reviewer's own check, which asserts the absence of the old
wording — an assertion about a string rather than about a claim, the same trap
the test added here documents. The right fix was not to edit an auditor's
evidence but to notice that a manifest rationale is a decision record about a
capability, not a changelog for itself. The history belongs in this entry, and
is here.

Accepted as in scope. `columns` is optional, nothing in this tool's input is
required, and by the provider's own wording "columns display values, filters
screen" — it changes what a saved scan renders, not what it may reach. The
capability still never trades, moves funds, or alters account permissions, so
the reviewed `allowed` / `mutates: true` decision carries forward unchanged.

This was not caught by reading the list. `TestTheShippedManifest::
test_create_scan_expanded_write_scope_is_explicit` pins that tool's property
set as an exact equality and failed on the automated PR, which is the only
signal that separated a widened write from 37 prose-only drifts.

The bot made no permission decision. Approval of the PR carrying this block is
the owner's review of the provider diff and authorizes the release coordinator
to merge, tag and publish this exact source.


## [0.3.1] — 2026-08-13

### Added

- A credential-separated manifest refresh workflow. Only the repository-scoped
  self-hosted Mac job can access the Robinhood Keychain, and that job has
  read-only repository permission and no GitHub App key. It performs two
  discovery-only observations, encrypts changed candidates with AES-256-GCM CMS
  before publishing one-day Actions artifacts, and never invokes a provider
  tool. The corresponding private key exists only as a GitHub-hosted job secret;
  public-repository artifacts never contain candidate plaintext.
- A GitHub-hosted PR job for same-set schema and metadata drift. It reuses the
  existing fail-closed refresh implementation, carries all reviewer decisions
  verbatim, bumps only the patch version, opens a PR and enables auto-merge.
  Tool additions or removals instead produce a blocked Draft PR without
  publishing unreviewed provider names.
- Approval-to-release coordination. After required checks and current owner
  approval, a separate release App verifies the bot identity, the exact file
  allowlist and the one-patch bump before creating an annotated tag. The tag
  workflow now verifies provenance and checksums, publishes a new GitHub
  release without an update path, downloads its assets, and verifies them
  again. It still does not publish to PyPI.

### Security

- The credential-bearing workflow has no `pull_request` or
  `pull_request_target` trigger, so fork code cannot be scheduled on the Mac.
  PR-writing and tag-writing use separate repository-scoped GitHub Apps; neither
  key is exposed to the Mac job, neither App may bypass branch protection, and
  a documented `v*` tag ruleset permits creation only by the Release App. An
  existing tag or release is never moved or overwritten.

## [0.3.0] — 2026-08-12

### Changed

- **The package version is now `0.3.0`.** Manifest `2026.08.09` adds
  `get_limited_margin_upgrade_info` to the allowed read set, so publishing the
  permission-expanded artifact as the already released `0.2.0` would give two
  different security boundaries the same package identity. Consumers still
  pin the manifest digest independently; the version bump identifies the new
  artifact and lets the release workflow publish it under a new tag.

### Added

- **DESIGN §12.5 is the published compatibility policy** — the last §12
  acceptance item, written now because `ainvest` is about to pin `v0.2.0` and a
  promise should be written down before it is relied on rather than after. It
  covers the four surfaces §12 names: the result envelope and its
  `envelope_version`, the nine `ErrorCode` **wire strings** with the
  `GatewayError` field set and the five CLI exit-code buckets, the manifest
  format's three version fields, and the `CredentialStore` protocol. It states
  the versioning rule — for a 0.x package the minor is the breaking position —
  and how that interacts with §12.4: compatibility is not a security verdict,
  and since §12.3 binds each review to the exact artifact it examined, a later
  compatible release inherits nothing.

  What it declines to promise is the load-bearing half. Error `message` text is
  human-facing and may change in a patch with no entry here — branch on `code`
  and `retryable`, never on prose. `retryable` is per-error and not a function
  of `code`: five raise sites can set it, two of them conditional on a 5xx
  status class, so a provider 5xx is retryable while a provider *request
  timeout* is not — `timeout` and `provider_error` each appear on both sides.
  `correlation_id` is public and **never populated** by anything in this
  package. The manifest's *content* is deliberately not a compatibility surface
  — it is expected to move, which is exactly what the pinned
  `expected_manifest_digest` is for. And `rh-mcp status` / `rh-mcp capabilities`
  JSON carries no version field of its own, unlike the envelope; that asymmetry
  is recorded rather than closed, because closing it means editing
  enforcement-path code, which §12.4 puts behind a review.

- **Fixtures for every surface §12.5 promises**, because a policy CI does not
  hold is worse than none:

  - `tests/test_errors.py` pins the nine literal error wire strings and the five
    literal exit integers. The existing golden table is keyed by enum *member*,
    so it asserted which bucket a member lands in without asserting the string
    that member carries. Measured on `b6d6a35` rather than assumed: renaming
    `capability_denied` to `capability_refused`, or moving
    `EXIT_CODE_PROVIDER_FAILURE` from 1 to 8, each left all 1176 tests green.
  - `tests/test_cli.py` pins the CLI's stderr error line, `rh-mcp: <code>:
    <message>`, for all nine codes. §12.5 names that line as one of the two
    places a consumer meets a wire string, and nothing asserted it: rewriting it
    to `rh-mcp error [CAPABILITY_DENIED]: …` left the suite green. The
    `test_errors.py` fixture asserts `str(ErrorCode.X) == "x"`, which is a
    property of `StrEnum`, not of `cli.py` — asserting the adjacent thing is the
    defect this whole change exists to retire.
  - `tests/test_credentials.py` pins the eight `CredentialStore` member names as
    a set. Seven are methods with in-package call sites, so `mypy` catches their
    removal; `namespace` has no reader anywhere in `src/` or `tests/`, and both
    deleting and renaming it left `mypy src` clean and the suite green. The
    member with no consumer is the one a refactor drops unnoticed.
  - `tests/test_manifest.py` and `tests/test_gateway.py` pin the whole key sets
    of `ReadinessAssessment`, `DriftFinding` and `CapabilityDescription` JSON.
    Renames were already caught, because every key is read by name; *additions*
    were not, and an added key is how an unversioned payload changes shape under
    a consumer.
  - `tests/test_cli.py` parses what `rh-mcp status` and `rh-mcp capabilities`
    actually write to stdout and pins those key sets, top level and per entry,
    in both directions. **This** is the mitigation §12.5 leans on when it
    accepts that the two payloads carry no version field. Pinning the objects
    above is not the same claim: `_cmd_capabilities` assembles its four
    top-level keys inline in `cli.py` and serializes the pinned type only for
    the list inside, so renaming `manifest_version` to `mv` left the suite
    green while the CLI demonstrably emitted the renamed key.

  Nothing was added for the envelope or `Readiness`: `test_to_json_dict_shape`
  already compares whole rendered dictionaries against literals, in both
  directions, and a redundant fixture is not free — it reads like coverage.

  The bullets above other than the first exist because an independent review
  disproved by mutation five "already defended, no fixture needed" claims in
  this change, across three rounds — three in the first draft, one more after
  round 1's own fix reproduced the same defect one layer up, and one more after
  round 2's fix left the ready branch of `status` unpinned. A sixth statement
  was disproved too, but it belongs in a different column: an enumeration of
  `retryable` raise sites that missed the two conditional ones, which is a
  miscount rather than an undefended surface. DESIGN §12.5 keeps the two
  separate and this entry follows it.

  The standing rule is now that no such claim enters DESIGN §12.5 without the
  mutation that demonstrates it.

- DESIGN §12.4 states when a manifest change needs a new external review and
  when it does not. The reviewers bind each verdict to the exact artifact they
  examined, and the provider drifted twice in three days — taken literally that
  puts every refresh behind an external review, which is not a policy anyone
  would follow. A refresh carrying dispositions forward does not need one; a
  disposition change, a tool-set change, a format change, or any change to
  enforcement code does. What is given up is stated rather than glossed: a
  refresh can carry an `allowed` disposition onto a tool whose schema changed
  underneath it, and the human reading of the refresh report is the control.

### Fixed

- **DESIGN §13 and §14 said the `v0.2.0` re-review was still outstanding.** It
  is not: §12.2 records **APPROVED_FOR_AINVEST_INTEGRATION** on 2026-08-04 bound
  to commit `46128a62`, and `security-review/v0.2.0/` is committed. Both "what
  remains" enumerations were written before the approval landed and edited
  afterwards without being re-read, so the document contradicted itself in three
  places. §12 has nothing outstanding; §14 step 7 has consumer contract
  integration and nothing else.

- **`## [0.2.0] — unreleased`** was never true. The tag, the GitHub release and
  its `SHA256SUMS` all exist, published 2026-08-04. Unlike the digest lines
  below it, this is not a published record being corrected — it is a heading
  that never matched reality, seven lines above the first wrong digest in the
  entry §12.5 now points consumers at.

- `scripts/refresh_manifest.py` restamped `reviewer.reviewed_at` with `now()`
  on every run, so two consecutive `--dry-run`s reported two different digests
  and neither matched what the real run wrote. A dry run exists to show the
  value you are about to accept and pin; one that cannot be trusted is worse
  than none. The fix is not a frozen clock — the reviewer block is carried
  forward like every other decision, because a refresh reviews nothing and
  stamping a new date claimed a review that did not happen.

- `actions/attest-build-provenance` majors are now refused by Dependabot, and
  `tests/test_dependency_bounds.py` asserts both the refusal and the premise
  behind it — that the action appears only in `release.yml`, which no
  pull-request CI run executes. If it ever moves into `ci.yml` the test fails,
  so the pin gets revisited rather than cargo-culted.

- Automated dependency review (`.github/dependabot.yml`), the last §12
  acceptance item outstanding besides the compatibility policy. Runtime
  dependencies are ungrouped so `mcp` and `httpx2` each get their own PR and CI
  run; dev tooling is grouped into one. Major bumps are refused rather than
  proposed — widening either cap is a §12 security-boundary change, and a PR
  that cannot merge still asks a reviewer to think in a dependency-update
  frame, which is the wrong frame for it.
- `tests/test_dependency_bounds.py` asserts the caps, that the runtime
  dependency set is exactly the two reviewed packages, and that dependabot's
  ignore rules agree with `pyproject.toml`. Both a comment and a robot config
  are edited by the same PR that would widen them, so neither is a check.

### Changed

- `v0.2.0` was re-reviewed as a fresh artifact by the independent reviewer and
  returned **APPROVED_FOR_AINVEST_INTEGRATION**, bound to commit `46128a62`
  and to the released wheel and sdist re-hashed from GitHub. Both prior
  blocking findings are recorded as resolved on the published surface. The
  report and the reviewer's tests are committed at `security-review/v0.2.0/`.
- DESIGN §12.1–12.3, README and `NOTICE` record the approval, what these
  reviews are and are not, and the two non-blocking items below.
- CI and the release workflow now discover reviewer suites with
  `find security-review -name 'test_*.py'` rather than naming files. Listing
  them was the same mistake as `TestNoEscapeHatch` asserting against one class:
  the next review's tests would land in the repo and silently not run. 38
  adversarial tests now run on every commit.

### Residual risks recorded, not fixed

- **Private names remain importable (reviewer P2).** A caller that deliberately
  imports `_open_provider_session` with `StoredTokenProvider` and
  `open_credential_store` can assemble a manifest-free session and place an
  order. Accepted under DESIGN §3, which already states that importing this
  package into a privileged process is not a security boundary. Recorded as a
  **consumer requirement**: use only `open_gateway` / `RobinhoodGateway.invoke`
  and the `rh-mcp` CLI.
- **One `v0.1.0` adversarial assertion is defeatable by renaming (reviewer
  P3).** Their `test_call_tool_protocol_accepts_arbitrary_provider_name_without_manifest`
  checks the first parameter is no longer named `provider_tool_name`, which a
  rename greens without adding a manifest check. The load-bearing check is
  `tests/test_public_surface.py`, which asks the question of every published
  name rather than of a list.

### Manifest

Newest first. Each block describes one manifest and is not amended by a later
one — see the note at the end of this section.

#### `2026.08.12` — saved-scanner configuration expanded

```
sha256:403ddc4c8a71bf470da906f572134c7d00684ae23af023e91df1872fc6d71b3f
```

**54 tools: 46 allowed, 8 denied** — the tool set, disposition split, and
35-read / 11-non-trading-mutation boundary are unchanged. Two consecutive
authenticated discoveries returned identical tool payloads. The provider
surface digest moved from `192f519c…` to `ba3ccf94…`, across five scanner
entries.

`create_scan` is the material change. Its input gained optional `scan_id`, so
the already allowed saved-scanner writer can append a new active configuration
version to an existing scan as well as create a new one. It can also persist a
raw expression filter that was previously described as preview-only. Existing-
scan updates use REPLACE semantics and require the complete intended filter
set; prior configuration versions are preserved, and expression validation is
transactional.

Its new provider prose repeatedly directs callers to
`get_scanner_datapoints`, but no such tool is offered. That is the sixth exact
dangling tool-shaped name in the recursive prose sweep, joining the five
recorded on `2026.08.09`. Nothing in this package follows provider prose, so
default-deny enforcement is unchanged; consumer requirement 5 remains
load-bearing.

The owner explicitly accepted that same-domain write expansion. `create_scan`
remains `allowed` / `mutates: true`, and its reviewer rationale now states the
expanded blast radius. It still cannot place or cancel an order, exercise a
position, move funds, or change account permissions. The package's security
boundary remains "no trading", not "no writes".

The other four entries do not gain a new top-level operation:

- `get_scans`, `run_scan`, and `update_scan_config` changed nested output
  descriptions so a custom filter's expression can be read and re-sent.
- `update_scan_filters` changed descriptions and its guide to make explicit
  that it still rejects expressions; preserving one requires `create_scan`
  with the existing `scan_id` and the full desired filter set.

No live tool was invoked during discovery or review. The candidate was used
only to enumerate the provider surface and produce this reviewed manifest. An
independent pre-merge review reproduced both interpreter gates and artifact
hashes, added scanner/trading/drift/prose adversarial tests, and approved the
exact release candidate after its documentation-history finding was corrected.

#### `2026.08.09` — a tool appeared, and the allowed set grew

```
sha256:718634721f97af891a05e4574bb59eafae149aa08eb46e805869a6ca42191043
```

**54 tools: 46 allowed, 8 denied** — 35 reads, 11 non-trading mutations, and
the same 8 trading denials as every manifest before it.

> **This manifest expands the permission set.** A capability was **added to the
> allowed set** — not merely catalogued — and DESIGN §12.4 lists a tool
> appearing among the changes that need a new independent external security
> review. That review is owed and has not happened. The internal review recorded
> below is not it.

The 54th tool is `get_limited_margin_upgrade_info`, **allowed**, `mutates:
false`. It takes only `account_number` and returns eligibility plus the web and
mobile links that start the limited-margin upgrade flow.

It was **denied** in the first draft of this change, on the reasoning that its
output is a route to an account state change. Independent review rejected that,
and the reason is worth recording because it is the kind of mistake a careful
argument can walk straight into: the manifest already contained the answer.
`get_option_level_upgrade_info` has the same shape — `account_number` in, an
upgrade URL out — gates the *higher* privilege of options trading, and has
shipped `allowed` / `mutates: false` since the first commit. The `get_accounts`
guide already directs a call to it, with a hardcoded
`applink.robinhood.com/upgrade_options` fallback. The defect was not either
verdict taken alone; it was that the manifest would have held both at once.

Denying it would also have falsified DESIGN §2.1's normative claim that the
denied set is exactly the trading surface, and would have created a
`denied` + `mutates: false` category that had never existed here — every
previous denial genuinely writes. Allowing keeps the denied set at exactly the
eight trading tools, all `mutates: true`, and that category never comes into
being.

`mutates: false` was upheld on review, on a shorter argument than the draft's:
§6 defines the field as whether *invoking* changes provider state, invoking
returns URLs, and the sibling — an upgrade-link tool shipped `mutates: false`
since day one — makes `false` the manifest's own precedent rather than a break
from it. (The draft also argued that `true` would corrupt the write-gate signal
consumer requirement 6 reads. That is weaker than it was put: a consumer stops
at `allowed: false` and never reaches `mutates`, so `true` would have misled
rather than corrupted. It now reads `allowed: true`, where the flag is load-
bearing and is covered by the same assertion that covers the other 34 reads.)

Two tools also drifted, neither disposition affected:

- **`get_accounts`** — one nested schema description. Account `type` gained a
  third value: `'cash'`, `'margin'`, `'limited_margin'`. Previously a retirement
  account reported `'margin'` and the description explained that this meant
  limited margin; now `limited_margin` is its own value, and the description
  extends it to managed and agentic accounts. Structure unchanged, so this is a
  value-domain change rather than a shape change — a consumer branching on
  `type` can now meet a string it has never seen. Flagged for consumers; not
  actionable inside this package, which does not interpret the field.
- **`get_equity_orders`** — description only, and it now instructs callers to
  call `get_advanced_orders` in parallel. The provider does not offer that tool.
  Nothing here acts on a description, so no enforcement is affected. It is also
  **not** novel: five such dangling references exist in the observed surface and
  four date to the first committed manifest (`b2d4e2b`). The original four are
  `get_quotes`, `get_crypto_positions`, `get_currency_pairs`, and
  `preview_scan`; the last is named twice in scanner schema descriptions.
  Consumer requirement 5 — discard provider prose from model context — is
  continuously load-bearing rather than newly so. Recorded in DESIGN §6.1.1.

`get_limited_margin_upgrade_info` was itself one of those dangling references on
`2026.08.05`, named by the `get_accounts` and `get_portfolio` guides before it
existed. These pointers are forward-looking, not provider errors.

Procedure, because it is not the usual one: `scripts/refresh_manifest.py`
refuses when a tool appears, by design and with no override, and it cannot
change a disposition. So each human decision was authored into the committed
manifest by hand and the mechanical refresh ran only after: the entry in
`7f1a54c`, the refresh in `5f08fb4`, and the review-directed reversal from
`denied` to `allowed` in its own commit on top. `provider_surface_digest` is
unchanged by the reversal — it covers the observed surface, not review
decisions — so only the full-manifest digest moved.

#### `2026.08.05` — refreshed for the `direction` field

`2026.08.05`, refreshed for the observed `direction` field on
`place_option_order` and `review_option_order`. 53 tools in and out, no
disposition moved, both affected tools denied either way.

```
sha256:49b7218278fc2aebb1a040c89b8c94f60750afe142d6b728e88771944a88093a
```

Recorded here because the preamble above requires it: manifest changes go under
`### Manifest` within the release that carries them, and this one had no entry —
the refresh landed with entries under **Fixed** and **Added** but not this one.

**And a correction that goes with it.** The `[0.1.0]` and `[0.2.0]` entries
below both print `sha256:49b7218…` beside manifest version `2026.08.03.1`.
Those two values do not go together. Both tags ship `2026.08.03.1` with
`sha256:70f88615716b05b8f547bf21ba756643ba2ded140202395998d428f63d84c91b` —
check with `git show v0.2.0:src/rh_mcp/manifests/read-manifest.json`.
`49b7218…` is `2026.08.05`, which is what `main` ships, what the README
publishes, and what this entry records. The refresh commit `b6d6a35` rewrote the
digest inside those two historical entries, so `[0.2.0]`'s "Unchanged … so a
consumer's pinned manifest digest does not move" now names a digest that did
move. The `v0.2.0` GitHub release notes publish the correct value; this file is
the only place carrying the wrong one, and it carries it under the two headings
a consumer pinning a tag jumps straight to.

Both wrong values are **left in place and marked in line**, which is the whole
of the fix. Silently substituting the right digest would rewrite a published
release record, and that is not a side effect a compatibility-policy change gets
to have. Leaving the line unmarked is a different act with a different cost — a
reader who jumps to their version's heading, which is how a changelog is read,
meets a wrong digest and no warning. A note 125 lines above it is not a warning.
So the record is preserved and the hazard is removed, and whoever owns the
release record can still decide to substitute.

By this file's own standard, borrowed from the tests: a line stating a wrong
digest under the right heading is worse than no line, for the same reason a
passing test that asserts something adjacent is worse than no test — it reads
like the thing it is not.

**One clause in the block above has since gone out of date, and is left as
written.** It says `49b7218…` "is what `main` ships, what the README publishes,
and what this entry records". The third is still true and is what the sentence
was for. The first two stopped being true when the first draft of manifest
`2026.08.09` moved to the intermediate digest `a6725f9c…`; the review-directed
permission decision then produced the final digest `71863472…` recorded one
block up. Editing the `2026.08.05` block would be doing exactly what `b6d6a35`
did to the `[0.1.0]` and `[0.2.0]` records, which is the error that block is
about; so each block describes its own manifest and this note records the later
history without claiming that either intermediate digest is current.

**Nothing here resolves the `[0.1.0]` / `[0.2.0]` corrections.** Those two
entries still print `49b7218…` beside manifest `2026.08.03.1`; both tags still
ship `70f88615…`; the bracketed corrections beside them are still the whole of
the remedy, and substituting the right string is still the release owner's
decision and nobody else's. The newer digest in the reviewed `0.3.0` source
changes none of that — it only adds a third value to keep distinct from the
other two.

## [0.2.0] — 2026-08-04

The response to the independent security review of `v0.1.0`, which returned
**CHANGES_REQUIRED**. The reviewer's report and their own adversarial tests are
committed at `security-review/v0.1.0/`; CI runs those tests on every commit.

**This is a breaking release.** Four names leave the public export surface.

### Security

- **Withdrew a manifest-free provider call path from the public API**
  (reviewer finding P0). `rh_mcp.transport.__all__` exported
  `open_provider_session` and `ProviderTransport`, whose
  `call_tool(provider_tool_name, ...)` accepted any string with no manifest
  lookup; `auth` exported `StoredTokenProvider` and `credentials` exported
  `open_credential_store`, which together attach a write-capable bearer token.
  The reviewer reached `place_equity_order` through the published API while
  DESIGN.md §1, the README and this changelog all said no public surface could.

  Calibrate this as what it is. DESIGN.md §3 already states that in-process
  separation is not a security boundary — code that can call
  `open_provider_session` is inside the broker process and can read the
  credential store directly — so this is **not** a privilege escalation and
  removing the exports stops no attacker who is already there. The defect is
  that a documented public contract was false, and the realistic failure is a
  consumer adapter importing a transport helper because it was exported and
  believing it was still inside the gateway.

  `AccessTokenProvider` was also withdrawn. Neither the reviewer nor four
  internal rounds named it; the new package-wide test found it.

  `GuardedJsonClient` and `open_json_client` were withdrawn on review of this
  fix. They are **not** a `call_tool` equivalent and do not reopen P0:
  `open_json_client(config)` accepts no token provider and the client's three
  verbs accept no headers, so no credential can be attached to a request made
  through them — pointing one at the pinned MCP endpoint yields an
  unauthenticated request. They leave because a single exported HTTP helper
  standing beside four withdrawn ones reads as deliberately retained, and this
  release's argument is that exported names get used. Nothing outside the
  package implements or calls either.

- **`invoke` now sends the validated argument snapshot** (reviewer finding
  P1). `preflight_read` validated a private copy of the arguments and returned
  only the `ManifestEntry`, so `invoke` forwarded the caller's original
  mapping. A `MutableMapping` that changed after validation put `side` and
  `quantity` on the wire. `preflight_read` now returns
  `PreflightResult(entry, arguments)` with the arguments deep-frozen, and
  `invoke` sends only that.

  This never let a caller change which *tool* was called, so it was not by
  itself a route to a trading tool. It defeated pinned input-schema
  enforcement on all 45 allowed capabilities, 11 of which write.

- **Package-wide escape-hatch tests** (`tests/test_public_surface.py`). The
  test that should have caught P0 existed and passed: `TestNoEscapeHatch`
  asked whether `RobinhoodGateway` had an escape hatch, while the claim it
  defended was about the package. The new sweep asks, of every module, what
  `from rh_mcp.<module> import *` actually binds and whether any of it — or
  anything it returns, unwrapped through `AsyncIterator` — offers a public
  `call_tool`, `access_token`, or one of the three `GuardedJsonClient` HTTP
  verbs. Deriving the rule is what makes it answer for the helper nobody has
  written yet; a list of the names already found would not have caught
  `AccessTokenProvider` or `open_json_client`.

### Changed

- **BREAKING.** `open_provider_session` is now `_open_provider_session`.
  `ProviderTransport`, `AccessTokenProvider`, `GuardedJsonClient`,
  `open_json_client`, `StoredTokenProvider` and `open_credential_store` are no
  longer in their modules' `__all__`. Those six remain importable under their
  existing names; only `open_provider_session` is renamed. After this,
  `from rh_mcp.transport import *` binds exactly `PRODUCTION_EGRESS_HOSTS`,
  `HttpJsonResponse`, `PayloadSource` and `ToolPayload` — four value types and
  a constant, and nothing that talks to the network. A consumer using only
  `GatewayConfig`, `open_gateway` and `RobinhoodGateway.invoke`, as DESIGN.md
  §7.1 and §10 direct, is unaffected.
- **BREAKING.** `manifest.preflight_read` returns `PreflightResult` rather
  than `ManifestEntry`. Callers read `.entry`, and must send `.arguments`.
- `ProviderTransport.call_tool`'s first parameter is `reviewed_tool_name`, not
  `provider_tool_name`. It is passed positionally throughout, so an
  implementation of the protocol is unaffected.

### Packaging

- **The sdist is now an allowlist** (reviewer finding P2). The released
  `rh_mcp-0.1.0.tar.gz` contains `.claude/settings.local.json`, which is in no
  commit at the tagged revision — the release was cut from a dirty working
  tree, and the published checksum matches that dirty artifact. The wheel was
  clean and byte-identical to a rebuild. No credential was in the file; the
  failure is reproducibility, since an sdist that is not derivable from the
  commit cannot be verified against it. `pyproject.toml` now enumerates what
  ships and `scripts/check_sdist.py` independently refuses anything else,
  including non-regular files, in CI.
- **Build provenance** (reviewer finding P2). `gh attestation verify` returned
  404 for the `v0.1.0` wheel because there was no release workflow at all.
  `.github/workflows/release.yml` now builds from the tag in a clean checkout,
  re-runs the full gate, and signs an OIDC provenance attestation over every
  artifact. It does not publish — §12 keeps a release a reviewed human event.

### Documentation

- **DESIGN.md §12.1 and `NOTICE` no longer say the independent security review
  was waived.** It was performed, it found P0 and P1, and both are fixed.
  `NOTICE` travels with any redistribution under Apache-2.0 §4(d), so the
  correction travels too. Both now also state plainly that the review's
  approval gate is bound to the `v0.1.0` artifacts and that **`v0.2.0` has not
  been re-reviewed**. *(Superseded: `v0.2.0` was re-reviewed as a fresh artifact
  and APPROVED on 2026-08-04, bound to commit `46128a62` — see DESIGN §12.2 and
  `security-review/v0.2.0/`. The sentence is true of what `v0.2.0` shipped and
  is left standing as that record, not rewritten. It is marked because §12.5 now
  sends a consumer to their own version's heading, where an unmarked line reads
  as current.)*
- Swept DESIGN.md, README.md, AGENTS.md and source docstrings for the whole
  class of stale-claim defect the reviewer found two instances of, rather than
  the two lines (reviewer finding P2). Corrected: `RobinhoodGateway(config,
  credential_store)` and `gateway.read(...)` in the §7.1 example, which should
  be `open_gateway(config)` and `gateway.invoke(...)`; `RobinhoodGateway`
  described as an async context manager, which it is not; manifest format
  "1.1", which is 1.2 and for which 1.1 is also refused; the disposition
  spelled `read_allowed`, which is `allowed` in the manifest and a Python
  attribute only; the CLI subcommand `auth status`, which is `auth-status`;
  "not yet released" and the §12/§14 status lists; and an architecture table
  that omitted four shipped modules and attributed the error contract to the
  wrong one.

### Manifest

Unchanged. `2026.08.03.1`,
`sha256:49b7218278fc2aebb1a040c89b8c94f60750afe142d6b728e88771944a88093a`.
Nothing in this release touches a disposition, a rationale, or a digest, so a
consumer's pinned manifest digest does not move.

> **[Corrected — do not pin the digest on the line above.]** The `v0.2.0` tag
> ships `2026.08.03.1` with
> `sha256:70f88615716b05b8f547bf21ba756643ba2ded140202395998d428f63d84c91b`,
> which is also what the `v0.2.0` GitHub release notes publish. Verify with
> `git show v0.2.0:src/rh_mcp/manifests/read-manifest.json`. `49b7218…` is
> manifest `2026.08.05`, which `main` shipped on 2026-08-05; commit `b6d6a35` substituted it
> into this entry while refreshing the manifest. The original line is preserved
> rather than rewritten — see `[0.3.0]` → **Manifest**, and DESIGN §12.5.

## [0.1.0] — 2026-08-03

First release. Nothing before this was published, so this entry describes the
whole surface rather than a diff.

### The boundary

`rh-mcp` is a default-deny gateway to Robinhood's official MCP server.
Robinhood advertises a single OAuth scope, `internal`, so **the credential this
software holds can trade** — there is no read-only scope to request. What
restrains it is a human-reviewed manifest committed to the package plus exact
digest comparisons made before every call.

**That boundary is "no trading", not "no writes."** The reviewed manifest
denies all six order tools and both order simulators, and allows 11
non-trading mutations (watchlist and saved-scan management) alongside 34 reads.
Every capability carries a reviewed `mutates` flag so a consumer gating writes
never has to infer which is which.

### Added

- `RobinhoodGateway` — async context manager with `readiness()` and
  `invoke(capability, arguments)`, returning versioned, SDK-neutral result
  envelopes. No public surface exposes an MCP session, a raw provider result,
  a provider tool name, or a generic tool call.
- `rh-mcp` CLI — `login`, `logout`, `auth-status`, `status`, `capabilities`,
  `read`, `admin discover`. No `call` command and no flag that relaxes
  manifest enforcement. Structured JSON to stdout alone; a failure emits
  nothing to stdout.
- Reviewed manifest with canonical digests: `rh-canon-1` canonicalization,
  per-tool schema and metadata digests, and a full-manifest digest covering
  every capability mapping, disposition, and rationale.
- Fail-closed readiness and per-call preflight (DESIGN.md §6.2), including
  argument validation against the pinned input schema with default-deny on
  argument *names* at every depth.
- Private MCP SDK v2 transport with bounded pagination, §8 resource bounds
  enforced while reading, and §7.1 content mapping. No `mcp.*` or `httpx2.*`
  type appears in any public signature, exception, serialized result, or
  annotation.
- `CredentialStore` protocol with macOS Keychain, file (development-only), and
  in-memory adapters. OAuth with dynamic client registration and PKCE-S256,
  a loopback callback bound to an explicit address, and single-flight refresh.
- Production egress pinned to `(host, port)` origins; TLS verification cannot
  be disabled; redirects rejected.
- `scripts/refresh_manifest.py` for the recurring case of provider drift. It
  carries every reviewer decision forward verbatim and has no flag to change
  one.

### Manifest

`2026.08.03.1` — 53 tools, 45 allowed, 8 denied.

```
sha256:49b7218278fc2aebb1a040c89b8c94f60750afe142d6b728e88771944a88093a
```

> **[Corrected — do not pin the digest in the block above.]** The `v0.1.0` tag
> ships `2026.08.03.1` with
> `sha256:70f88615716b05b8f547bf21ba756643ba2ded140202395998d428f63d84c91b`.
> Verify with `git show v0.1.0:src/rh_mcp/manifests/read-manifest.json`.
> `49b7218…` is manifest `2026.08.05`, which `main` shipped on 2026-08-05; commit `b6d6a35`
> substituted it into this entry while refreshing the manifest. The original
> block is preserved rather than rewritten — see `[0.3.0]` → **Manifest**,
> and DESIGN §12.5. (`v0.1.0` should not be used with a real credential in any
> case; see **Known limitations** below.)

Produced by owner-assisted discovery on 2026-08-03 and reviewed by hand. The
denied set is exactly the trading surface: `place_equity_order`,
`place_option_order`, `exercise_option`, `cancel_equity_order`,
`cancel_option_order`, `cancel_option_exercise`, `review_equity_order`,
`review_option_order`.

The two `review_*` simulators are denied despite claiming not to place
anything. `review_equity_order`'s input schema is `place_equity_order`'s minus
only the idempotency key, with the same required set; allowing it would mean
forwarding a complete order payload with nothing but the tool name between it
and a fill.

Superseding `2026.08.03` after observed provider drift the same day:
`get_accounts` gained an output field and `get_portfolio`'s output schema
description changed. No disposition moved.

### Known limitations

- **No independent security review** *at the time of this release.* The
  requirement was deliberately waived, not met. It has since been performed
  against these exact artifacts and returned **CHANGES_REQUIRED**: see
  `security-review/v0.1.0/REPORT.md` and the `0.2.0` entry above. Two blocking
  findings apply to `0.1.0` as published — a public transport export accepting
  an arbitrary provider tool name, and argument validation whose result was
  discarded. **Do not use `0.1.0` with a real trading-capable credential.**
- **The released sdist is not reproducible from the tagged commit.** It
  contains `.claude/settings.local.json`, absent from the commit, and its
  published checksum matches that dirty artifact. The wheel is clean and
  rebuilds byte-identically; prefer the wheel.
- Manifest format 1.2 cannot distinguish a provider that omitted `description`
  or `annotations` from one that sent `""` or `{}`, so a provider switching
  between those spellings produces no drift finding.
- Tool descriptions from this provider contain agent-directed imperatives,
  including instructions to call a tool absent from the surface and to embed
  an unmasked account number in a URL. They are provider-controlled text; a
  consumer feeding them into a model context is accepting instructions
  Robinhood can change at will.
- **Production runs on macOS.** The only adapter accepted in production mode is
  `keychain`, which shells out to the macOS `security` tool; `file_dev` and
  `in_memory` are refused there by `GatewayConfig`. Deploying the broker on
  another platform fails closed at start-up with `configuration_error: the
  macOS security tool was not found; the keychain adapter needs macOS`, which
  is the intended behaviour rather than a gap to route around. §5.2 anticipates
  an injected secret-manager adapter (Vault, AWS/GCP secret managers) for other
  platforms; none ships, because the first deployment target is macOS.
- The `stdio` development transport bounds payload size after decoding rather
  than during, unlike the HTTP path.

<!-- manifest-automation:release-links-start -->
[Unreleased]: https://github.com/likefudan/rh-mcp/compare/v0.5.0...HEAD
[0.6.0]: https://github.com/likefudan/rh-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/likefudan/rh-mcp/compare/v0.4.4...v0.5.0
[0.4.4]: https://github.com/likefudan/rh-mcp/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/likefudan/rh-mcp/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/likefudan/rh-mcp/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/likefudan/rh-mcp/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/likefudan/rh-mcp/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/likefudan/rh-mcp/compare/v0.3.0...v0.3.3
<!-- manifest-automation:release-links-end -->
[0.2.0]: https://github.com/likefudan/rh-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/likefudan/rh-mcp/releases/tag/v0.1.0
