# rh-mcp

A default-deny Python Read Gateway for Robinhood's official MCP server
(`https://agent.robinhood.com/mcp/trading`). It is intended to run inside a
dedicated read-broker process and expose only tool schemas that have been
discovered, reviewed, pinned, and marked read-allowed.

The public surfaces are:

- **Library** — `open_gateway(config)`, an async context manager yielding a
  `RobinhoodGateway` whose `invoke(capability, arguments)` returns versioned,
  SDK-neutral, bounded JSON result envelopes. Import it as
  `from rh_mcp.gateway import open_gateway`; the top-level `rh_mcp` package
  re-exports nothing.
- **CLI** — `rh-mcp`, for authentication, readiness diagnostics,
  owner-assisted manifest discovery, and reviewed read capabilities.

Eleven of the forty-six allowed capabilities mutate state — watchlists and
saved scans, never orders or funds. Since `0.4.0` they are **refused by
default**: `GatewayConfig.allow_mutations` gates them and defaults to `False`,
so a consumer that only reads gets that enforced in code rather than by
trusting the manifest's contents. Set `allow_mutations=True` on `GatewayConfig` to use them — **through the
Python API only**. `GatewayConfig.from_env` reads no variable for it, so no CLI
invocation can reach a manifest write: `rh-mcp read` on any of the eleven is
refused with no way to override it from the environment. (`login` and
`logout` do change state — a registration POST and a credential deletion —
but neither goes through the manifest, and neither can touch the account.) That is
deliberate: the CLI is an operator tool run against a live credential, and a
switch that turns on writes is not one to expose to a stray shell variable. A
refused write is indistinguishable from an unknown capability, so the error
channel cannot be used to map the write surface; `capabilities()` reports
`mutates` openly instead.

There is deliberately no arbitrary `call_tool` or raw MCP session interface.
(In `v0.1.0` there was one, via `rh_mcp.transport`; see Status below.)
OAuth credentials are capable of trading because Robinhood does not advertise
separate read/write scopes; the committed manifest and fail-closed schema
checks are therefore the security boundary. That boundary is **"no trading",
not "no writes"** — the reviewed manifest denies every live trading and order
simulation tool, and allows 11 non-trading mutations (watchlist and
saved-scan management) alongside its reads. Each entry carries a reviewed
`mutates` flag, so a consumer that gates writes never has to infer which
capabilities are which.
Consumers must independently pin the canonical full-manifest digest. The
gateway refuses readiness when that expected digest does not exactly match and
includes the active digest in readiness and every successful result envelope.

Investment strategy, domain normalization, risk limits, approvals, and live
trading gates belong in the consuming application rather than this transport
gateway.

## Status

**Released.** `v0.1.0` shipped on 2026-08-03; `v0.2.0` responded to its
independent security review; and `v0.3.0` ships the permission-expanded
manifest lineage and scanner refresh described below. All seven DESIGN.md §14
build-order steps have landed except the remainder of step 7, and the reviewed
manifest is committed. `DESIGN.md` is the authoritative spec.

The `v0.3.0` release introduced a package identity for the permission-expanded
manifest lineage observed on `2026.08.09`, distinct from the already released
`v0.2.0` artifact. It also carried the owner-reviewed `2026.08.12` scanner
refresh described below.

Owner-assisted discovery ran against the live Robinhood server on 2026-08-03
and has been re-run on each observed drift since. A human has reviewed all 76
discovered tools: **46 allowed, 30 denied**. The 14 tools added on 2026-09-06
remain default-denied: crypto trading and preview operations, alert mutations,
and crypto/alert reads that no current consumer needs. The earlier eight
trading/simulation tools and four SEC reads also remain denied. The allowed set
remains 35 reads plus 11 non-trading
mutations (watchlist and saved-scan management), each carrying a reviewed
`mutates` flag so a consumer gating writes never has to infer which is which.

The 35th read arrived on `2026.08.09`: `get_limited_margin_upgrade_info`,
which returns limited-margin eligibility and the links that start the upgrade
flow. It is a permission expansion, and the first time the allowed set has
grown since the manifest was first committed.

The former 36th read, `get_equity_news`, appeared on `2026.08.28`. It resolved a
ticker to recent publisher-attributed articles with bounded pagination. Its
input has no account, order, cash, position, watchlist, or scan field and
invoking it changes no provider state. Article text remains untrusted provider
data and grants no authority to call another tool.

On `2026.09.30` the provider withdrew `get_equity_news` and added four tools:
analyst ratings, politician trades, scanner datapoints, and a scan preview.
All four additions are default-denied and non-mutating. Their schemas are
recorded for drift detection, but no consumer gains a callable capability;
the allowed read surface returns to 35.

Four SEC filing reads appeared together on `2026.08.30`:
`get_sec_filing_index`, `get_sec_filing`, `get_sec_filing_facts`, and
`get_sec_filing_facts_catalog`. They accept only ticker, filing, date, concept,
section, and pagination selectors; they have no account, order, cash,
position, watchlist, or scan input and change no provider state. Filing text,
facts, identifiers, concepts, and pagination values remain untrusted provider
data and grant no authority to invoke another capability. All four remain
`denied` / `mutates: false`: recovering from drift does not silently expand
permissions, and a consumer that actually needs SEC data must request a
separate permission review.

Fourteen crypto and alert tools appeared together on `2026.09.06`. Two can
place or cancel live crypto orders; four mutate persistent alert state; one
previews a crypto order; and seven read crypto or alert data. All fourteen are
explicitly denied. Their `mutates` flags record the actual blast radius, but no
annotation, name, or non-mutating shape grants permission. Existing consumers
gain no new callable capability from this drift recovery.

On `2026.08.12`, Robinhood expanded `create_scan` within the already allowed
saved-scanner write domain: it can append a new active configuration version
to an existing scan and persist expression filters. It remains
`allowed` / `mutates: true`; the expansion cannot place orders, move funds, or
change account permissions. Four other scanner tools changed only their
schemas' explanatory text so those expression filters can round-trip. The new
provider prose also named `get_scanner_datapoints` before that tool appeared on
the offered surface on `2026.09.30`. Descriptions remain inert in this gateway
and must not be forwarded into a model or user-facing context.

<!-- manifest-automation:current-start -->
The current source declares package version `v0.6.0` and carries
manifest `2026.12.15`. Its full-manifest digest is:

```
sha256:909b7346e8b7a9c7837890d934fef798cb0e93a8552ce17d5554b0cc7434e3b0
```

The version and digest belong to this source tree. A GitHub release exists only
after the tag workflow has completed; consumers should pin both values from the
same tagged artifact.
<!-- manifest-automation:current-end -->

The DESIGN.md §12 acceptance list is now complete: the changelog, the tagged
artifact with checksums, the independent security review, and the published
**compatibility policy** (DESIGN.md §12.5) have all landed. §12.5 is what a
consumer reads before pinning — it states what the result envelope, the nine
error wire strings, the CLI exit codes, the manifest format fields, and the
`CredentialStore` protocol promise across a version change, and what they
deliberately do not.

**Two released-artifact review reports, plus two pre-merge manifest-change
reviews, plus one in-project source review.** The first found blocking defects
in `v0.1.0`; the second approved `v0.2.0`. PR #34 independently reviewed the
`2026.08.09` permission expansion, and PR #35 independently reviewed this
`2026.08.12` scanner refresh before merge. `security-review/0.3.3/` holds an
in-project adversarial review of `0.3.3` source — a fresh agent, no prior
context, no tag and no attested artifact to examine — whose disposition is
`INTERNAL_ADVERSARIAL_REVIEW_PASS_WITH_CONDITIONS` and which is **not** an
external released-artifact review and does **not** discharge §12.4.

An AI-assisted reviewer outside this project examined the exact `v0.1.0`
artifacts and returned **CHANGES_REQUIRED**: a public transport export that
accepted an arbitrary provider tool name with no manifest check (reaching
`place_equity_order`), and a validated-argument snapshot that `invoke`
discarded in favour of the caller's live mapping. Four prior review rounds,
all run under the same orchestration as the implementation, found neither.

Both are fixed in `v0.2.0`, which was then re-reviewed as a fresh artifact and
returned **APPROVED_FOR_AINVEST_INTEGRATION**.

The first two reviews are committed in full at `security-review/`, including
the reviewers' own adversarial tests — 38 of them, which CI runs on every
commit. The PR #34 and #35 reviews are recorded on their pull requests and bind
only the exact pre-merge source and locally rebuilt artifacts they name. All
four are AI-assisted reviews with a disclosed independence limitation, not
human penetration tests or certifications. See DESIGN.md §12.1–12.3 and
`NOTICE`.

### Production runs on macOS

The only credential adapter accepted in production mode is `keychain`, backed
by the macOS `security` tool. `file_dev` stores a trading-capable credential as
plaintext JSON, so `GatewayConfig` refuses it in production rather than letting
a deployment degrade into it.

A broker started on another platform fails closed at start-up:

```
configuration_error: the macOS `security` tool was not found;
                     the keychain adapter needs macOS
```

That is the intended behaviour, not a gap to route around. DESIGN.md §5.2
anticipates an injected secret-manager adapter — Vault, AWS or GCP secret
managers — for other platforms; none ships, because the first deployment target
is macOS. `CredentialStore` is a narrow protocol, so adding one is a small
piece of work when a deployment needs it, and it also solves moving a
credential between machines, which matters because the first login must open a
browser.

### Automated manifest refresh

Discovery needs the Robinhood credential, so it runs on the Mac that holds it
— and **not as a GitHub Actions job**. An hourly, wake-aware LaunchAgent runs
`contrib/local_refresh_trigger.sh` from the owner's own checkout. It makes two
discovery-only observations one minute apart against the manifest currently on
`main`, encrypts the candidate with AES-256-GCM CMS, and, when something
changed, pushes only the ciphertext and a safe summary to a short-lived
`observation/<id>` branch. It then dispatches
`.github/workflows/manifest-refresh.yml` with the result, keeps the Mac awake
until that run finishes, and deletes the branch. The trigger skips once a run
is active or successful for the UTC day and retries failures at most three
times; a failed local observation is dispatched too, so it counts.

The Mac is deliberately not a self-hosted runner. A runner executes whatever
workflow names its label, from any branch, as the user whose Keychain holds a
credential that can trade; anyone able to push a branch could run code next to
it. The code that runs on the Mac now is the checkout the owner last pulled,
and it changes only when the owner pulls. The repository should have no
self-hosted runner at all, and the review site refuses OIDC tokens from one.

What this does not do is authenticate the observation. Anyone who can push a
branch and dispatch the workflow can submit a made-up candidate (the
encryption certificate is public). It can only become a pull request the
owner must approve, or a web review the owner must sign; decisions are never
taken from a candidate.

When the tool set is unchanged, the GitHub-hosted half carries every reviewed
decision forward, bumps the patch version, opens a PR and enables auto-merge.
The owner still has to read the provider diff and approve it; the PR body now
carries a structured per-tool schema diff. When a tool appears or disappears
— **or an already-allowed tool's input widens** (a new property, a relaxed
`required`, an opened `additionalProperties`, a wider enum or bound), gains an
order-ticket argument, loses `readOnlyHint` or gains `destructiveHint` — the bot
instead opens a blocked Draft PR containing only counts and hashes; unreviewed
provider names remain encrypted. The last case is the 0.3.3 review's P2-2: a
refresh used to carry `allowed` onto a widened write in silence.

#### Reviewing a changed tool set

The Mac already holds the plaintext observation, so on a
`review_required` observation it also leaves a private, owner-only (`0700`/`0600`)
review in `~/Library/Application Support/rh-mcp/pending-review/<surface>/`,
named by the same 16-hex prefix as the Draft PR's branch:

- `review.md` — every added, removed and changed tool, with a **suggested
  category** (`trading`, `account_control`, `mutation`, `evaluate`, `read`,
  `unknown`), **risk flags** (`ORDER_ARGUMENTS`, `ORDER_WORD_FILTER`, `TRADING_SHAPED_NAME`,
  `READ_ONLY_HINT_CONFLICT`, `ACCOUNT_SCOPED`, `DESTRUCTIVE_HINT`,
  `DESCRIPTION_DIRECTIVE`, …), the reasons, and a schema diff marking every
  widening;
- `candidate.json` — the stable observation;
- `decisions.json` — a worksheet. Every new tool is pre-filled `denied` and
  `reviewed: false`.

The classifier is `scripts/tool_review.py`. It reads names, input property
names, annotations and description wording and says what a tool *looks like*;
it never decides. Checked against the 76 human decisions in the shipped
manifest, its suggested `mutates` agrees with every one, and every order tool
classifies as `trading`. Fill the worksheet (disposition, mutates, a rationale,
`reviewed: true`; acknowledge removals; `keep` or `deny` each widened allowed
tool), then:

```
uv run python scripts/tool_review.py apply candidate.json decisions.json --reviewer "<name>"
```

`apply` refuses when any decision is missing or unreviewed, when the worksheet
was written for a different candidate or base manifest, when a write-shaped
tool is allowed as `mutates: false`, and always when a trading-shaped tool is
allowed. It carries every other decision forward verbatim, stamps the review,
and checks that the result loads. Updating the pinned digest and the pinned
input tables in `tests/test_manifest.py` stays a deliberate, separate step.
The same three commands (`report`, `worksheet`, `apply`) work on any candidate
from `rh-mcp admin discover`, off the probe Mac too.

The same review can be done in a browser: `review-site/` is a Cloudflare
Worker for `trading.llmat.dev` that shows the classified review behind
Cloudflare Access, takes the decisions, and has you sign them with a passkey.
GitHub Actions verifies that signature against `.github/reviewer-passkeys.json`
and opens the manifest PR. See `review-site/README.md`.

The passkey protects against a compromised review site, not against a
compromised GitHub account: write access to this repository is the root of
trust for everything above. DESIGN.md §6.3 spells out who is trusted with
what.

One-time repository setup:

1. On the Mac whose login Keychain contains the `rh-mcp` credential, keep a
   checkout of `main` and have `uv` and an authenticated `gh` installed. Do
   **not** register the Mac as a self-hosted Actions runner. The checkout is
   the code that runs next to the credential: update it with `git pull` only
   after reading what changed.
2. Create a PR GitHub App with repository permissions **Contents: read/write**
   and **Pull requests: read/write**, install it only on `likefudan/rh-mcp`, and
   configure `RH_MCP_BOT_APP_CLIENT_ID` as an Actions variable,
   `RH_MCP_BOT_APP_PRIVATE_KEY` as a secret (see step 4 for where), and its
   exact bot login (including `[bot]`) as `RH_MCP_BOT_LOGIN`.
3. Configure the private key corresponding to
   `.github/manifest-observation-cert.pem` as the
   `RH_MCP_OBSERVATION_DECRYPT_KEY` Actions secret. It is used only by the
   GitHub-hosted jobs; the Mac has only the public certificate.
4. Create a separate Release GitHub App with only **Contents: read/write**.
   Configure `RH_MCP_RELEASE_APP_CLIENT_ID` and
   `RH_MCP_RELEASE_APP_PRIVATE_KEY` the same way. The separate identity means
   a PR-writing token cannot mint a release tag. Keep both App private keys
   as secrets of the `manifest-automation` environment, restricted to the
   `main` branch, not as repository secrets: a workflow file pushed on any
   other branch can read a repository secret and cannot read these.
5. Enable auto-merge and protect `main`: require one owner approval, dismiss
   stale approvals after new commits, require both CI interpreter jobs and the
   package job, require conversations to be resolved, and grant neither App a
   bypass. Add a tag ruleset matching `v*` that blocks creation except for the
   separate Release App (and an owner emergency bypass). This is what prevents
   the PR App's branch-writing permission from minting a release tag.
6. Install `contrib/com.likefudan.rh-mcp.refresh-trigger.plist` as documented
   in that file. It runs at load: a no-drift observation should show up as one
   successful `Robinhood manifest refresh` run without a branch or PR. After
   that, the hourly trigger is idempotent and only a changed observation
   creates work. The workflow cannot usefully be started by hand; it only
   records what the Mac observed.

The local observation retries only the CLI's provider/runtime failure
bucket (exit `1`), with bounded 5- and 15-second delays. Authentication,
configuration and usage failures stop immediately. Detailed child-process
stderr never leaves the Mac: it overwrites
`~/Library/Logs/rh-mcp/manifest-refresh-last-error.log` as a mode-`0600` local
diagnostic, and removes a stale diagnostic after the next successful discovery.

After an ordinary refresh PR is approved and its required checks pass, GitHub
auto-merges it. `.github/workflows/auto-release.yml` runs on the resulting push
to `main`, finds the merged automation PR behind that commit, and re-checks
the App identity, current approval, exact file allowlist and one-patch version
bump before the separate Release App creates an annotated tag. The tag workflow then rebuilds,
tests, attests, publishes and downloads the GitHub release assets to verify
their checksums. Existing tags and releases are never moved or overwritten.

Any other release (a code change, a web review) is cut by the owner: either by
pushing an annotated `vX.Y.Z` tag on a commit of `main`, or on the review
site's "发布" page, which signs the version and the head commit of `main` with
a passkey. `.github/workflows/release-tag.yml` verifies that signature
(`scripts/release_approval.py`), and that the commit is on `main` and declares
that unreleased version, before the Release App creates the tag.

### One residual risk, and it is a requirement on you

A caller that imports underscore-prefixed internals by name can still assemble
a session that bypasses the manifest. This is accepted rather than fixed:
DESIGN.md §3 already says importing this package into a privileged process is
not a security boundary, so a caller able to do that already holds the
credential.

It is narrower than it was. `rh_mcp.trading_floor` is a manifest-independent
floor checked inside the private session's `call_tool` itself: a tool name
shaped like placing, cancelling, replacing, reviewing or previewing an order,
exercising an option or moving money, or any order-ticket argument (`side`,
`quantity`, `limit_price`, `time_in_force`, `legs`, …), is refused before the
wire. The call the v0.2.0 reviewer demonstrated — `place_equity_order` through
`_open_provider_session` — now fails with `capability_denied`. The same floor
makes a manifest that *allows* such a tool fail to load. What it does not stop
is a caller that builds its own MCP client from the stored token.

The consequence is exact, and the reviewer recorded it as a consumer
requirement:

> Use only `open_gateway` / `RobinhoodGateway.invoke` and the `rh-mcp` CLI. A
> consumer that does cannot bypass the manifest. A consumer that imports
> underscore-prefixed names can.

### Canonicalization and digests

Digest comparisons are the whole boundary, so the canonical form is
specified rather than left to an implementation. `rh-canon-1` is written out in
the module docstring of `src/rh_mcp/canonical.py` and pinned by golden vectors
in `tests/test_canonical.py`. Object key order and insignificant whitespace do
not change a digest; array order and semantically meaningful values do. The
algorithm version is recorded inside every derived digest and inside the
manifest, so changing it is an explicit migration rather than a silent
revaluation of every pin.
