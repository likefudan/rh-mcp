// Used by tests/test_review_approval.py: sign a payload the way a browser
// would, so the Python verifier is checked against the JavaScript signer.
import { readFileSync } from "node:fs";
import { makePasskey, sign } from "./helpers.js";

const signed = JSON.parse(readFileSync(process.argv[2], "utf8"));
const passkey = await makePasskey("Web Reviewer");
const assertion = await sign(passkey, signed);
process.stdout.write(JSON.stringify({
  approval: { format: "rh-mcp-review-approval/1", signed, assertion },
  passkeys: { rp_id: "trading.llmat.dev", origin: "https://trading.llmat.dev", passkeys: [passkey.entry] },
}));
