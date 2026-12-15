# Web review site — `trading.llmat.dev`

Review new or changed Robinhood tools in a browser instead of on the Mac,
and manage what the gateway exposes (`#/tools`: every tool in the reviewed
manifest on `main`, grouped as read / write-off-by-default / not exposed; read
live from the public repository, cached 5 min, behind Access like every page).

Permission changes to already-reviewed tools (open a denied tool, close an
allowed one) are staged in the page, signed once with the passkey
(`kind: permission_change`), and applied by
`.github/workflows/manifest-permission-apply.yml` →
`scripts/review_approval.py apply-permissions`, which re-checks every rule
(trading-shaped tools never open; only `disposition` changes) and opens a PR.
By the owner's decision of 2026-12-12 the workflow approves that PR itself
once the signature verifies, and it merges and is released without a further
click on GitHub. A changed tool set from the hourly refresh still needs the
owner's approval on GitHub.
A release is requested here too (`#/release`, `kind: release`): the page shows
the head of `main`, the version it declares and its changelog section, and the
passkey signs exactly that version and commit.
`.github/workflows/release-tag.yml` → `scripts/release_approval.py verify`
checks the signature, that the commit is on `main` and declares that
unreleased version, and then tags it with the Release App; `release.yml`
builds and publishes from the tag as before. The page reads the public
repository through the GitHub API.

Discovery stays on the Mac: the Robinhood token can trade, so it never leaves
the Keychain. The site only ever sees tool **schemas**.

```
Mac ─(sealed observation)─▶ GitHub-hosted job ─(GitHub OIDC)─▶ Worker ─▶ R2 (private)
                                      │
reviewer ──(Cloudflare Access + passkey)──▶ page: decide, sign with passkey
                                      │
                                      └─(workflow_dispatch)─▶ GitHub Actions
                                           fetch approval + candidate (GitHub OIDC)
                                           verify passkey signature against
                                             .github/reviewer-passkeys.json
                                           tool_review rules again → manifest PR
                                           owner approves PR on GitHub → merge
```

## What can go wrong, and what still holds

| Compromised | Can | Cannot |
|---|---|---|
| A GitHub account or token that can merge to `main` | change the manifest, the workflows and the passkey list; this is the root of trust and the passkey does not defend it | nothing here stops it; a trading-shaped tool additionally needs a change to `rh_mcp.trading_floor`, which is ordinary code in the same repository |
| Worker / R2 / Cloudflare account | withhold or replay a review, show a misleading page | forge or alter a signed decision (key is on your device; public key is in git), allow a trading-shaped tool, merge |
| Write access to the repository | dispatch `manifest-refresh.yml` with a made-up observation, which adds a fake pending review | approve it |
| A GitHub OIDC token (10 min, minted per job) | upload (only `manifest-refresh.yml` on main) or read an approval (only the matching apply workflow or `release-tag.yml` on main) | approve |
| Dispatch token | start the apply workflow or `release-tag.yml` | make either accept an unsigned request |
| `LIVE_ORDER_TOKEN` (ainvest on the Mac) | publish a live-order request for the owner to look at; read decisions | approve or reject anything; a request it publishes still needs the owner's passkey, and the Mac only acts on requests it created itself |
| The passkey together with the Access login | change tool permissions within the rules; release what is already on `main` | put code on `main`, release a commit that is not on `main`, move a tag, open a trading-shaped tool |

Trading-shaped tools are refused in the page, in the Worker, by
`tool_review.py apply`, and by the manifest loader (`rh_mcp.trading_floor`).

## Deploy (once)

Needs a Cloudflare API token with Workers Scripts, Workers R2 Storage, Access
Apps and Policies (account) and Workers Routes + DNS (zone `llmat.dev`).

1. `npx wrangler r2 bucket create rh-mcp-reviews`
2. Cloudflare Zero Trust → Access → Applications → self-hosted app for
   `trading.llmat.dev`, policy: allow only your email; login method GitHub (with
   a passkey on that account) or another IdP that enforces WebAuthn. Copy the
   application **AUD** tag and your team domain.
3. Set vars (`ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ALLOWED_EMAILS`,
   `REVIEWER_PASSKEYS`) and one secret:
   - `GITHUB_DISPATCH_TOKEN` — fine-grained PAT, repository `likefudan/rh-mcp`
     only, permission **Actions: read and write**, nothing else. Paste it in
     the dashboard: Workers & Pages → `rh-mcp-review` → Settings → Variables
     and Secrets → Add → Secret.

   No shared upload or CI token is needed: both GitHub jobs prove themselves
   with a GitHub Actions OIDC token whose audience is this site, and the Worker
   accepts it only for the named workflow file on `main`, on a GitHub-hosted
   runner. `UPLOAD_TOKEN` / `CI_TOKEN` remain accepted as
   optional fallbacks if ever set.
4. `npx wrangler deploy` from `review-site/`.
5. The workflows default to `https://trading.llmat.dev`; set the repository
   variable `RH_MCP_REVIEW_SITE_URL` only to point them elsewhere.
6. Open `https://trading.llmat.dev/register`, create a passkey, and add the
   printed JSON to `.github/reviewer-passkeys.json` by PR and to
   `REVIEWER_PASSKEYS`. Until then every approval is refused.

## ainvest live-order approval (v1, disabled in ainvest by default)

`#/orders` shows live orders that ainvest on the Mac has proposed. The owner
approves or rejects each one with a passkey; the signed object is
`{"format": "ainvest-live-order-approval/1", "request": <the Mac's request>,
"decision": "approve" | "reject"}`. The Mac fetches the decision and verifies
it itself against the request it kept and its own passkey registry, so the
site is only a relay (see ainvest `docs/live-orders.md`).

The Mac talks to `/api/mac/live-orders` with a bearer `LIVE_ORDER_TOKEN`
(Worker secret, same value in the Mac Keychain). Access must bypass
`/api/mac` the way it bypasses `/api/ci`; the owner's pages and
`/api/live-orders/...` stay behind Access. Until the secret exists every Mac
call is refused (401).

## Test

```
node --test review-site/test/*.test.js
uv run pytest tests/test_review_approval.py   # includes JS-signs / Python-verifies
```
