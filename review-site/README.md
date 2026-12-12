# Web review site — `trading.llmat.dev`

Review new or changed Robinhood tools in a browser instead of on the probe Mac.
Discovery stays on the Mac: the Robinhood token can trade, so it never leaves
the Keychain. The site only ever sees tool **schemas**.

```
probe Mac ──(upload token, HTTPS)──▶ Worker ──▶ R2 (private)
                                      │
reviewer ──(Cloudflare Access + passkey)──▶ page: decide, sign with passkey
                                      │
                                      └─(workflow_dispatch)─▶ GitHub Actions
                                           fetch approval + candidate (CI token)
                                           verify passkey signature against
                                             .github/reviewer-passkeys.json
                                           tool_review rules again → manifest PR
                                           owner approves PR on GitHub → merge
```

## What can go wrong, and what still holds

| Compromised | Can | Cannot |
|---|---|---|
| Worker / R2 / Cloudflare account | withhold or replay a review, show a misleading page | forge or alter a signed decision (key is on your device; public key is in git), allow a trading-shaped tool, merge |
| Upload token (on the Mac) | add a fake pending review | approve it |
| CI token (GitHub secret) | read pending reviews | approve |
| Dispatch token | start the apply workflow | make it accept an unsigned review |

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
   `REVIEWER_PASSKEYS`) and secrets:
   - `UPLOAD_TOKEN` — random 32 bytes; also written to the Mac at
     `~/Library/Application Support/rh-mcp/review-upload-token` (chmod 600).
   - `CI_TOKEN` — random 32 bytes; also the GitHub secret
     `RH_MCP_REVIEW_CI_TOKEN`.
   - `GITHUB_DISPATCH_TOKEN` — fine-grained PAT, repository `likefudan/rh-mcp`
     only, permission **Actions: read and write**, nothing else.
4. `npx wrangler deploy` from `review-site/`.
5. GitHub: set the repository variable `RH_MCP_REVIEW_SITE_URL` to
   `https://trading.llmat.dev`.
6. Open `https://trading.llmat.dev/register`, create a passkey, and add the
   printed JSON to `.github/reviewer-passkeys.json` by PR and to
   `REVIEWER_PASSKEYS`. Until then every approval is refused.

## Test

```
node --test review-site/test/*.test.js
uv run pytest tests/test_review_approval.py   # includes JS-signs / Python-verifies
```
