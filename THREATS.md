# THREATS.md
Every test is in `test/guarantees.test.js` (`npm test`). Authorisation lives in two functions in `server.js`: `levelOf()` and `canManage()`. They read the database on every request, so there is no cache to go stale.

| # | Way in | How it is stopped | Test |
|---|--------|-------------------|------|
| 1 | Guess or change a doc id / URL | Ids are 128-bit random hex, validated against `^[0-9a-f]{32}$` before any query. Access is decided from the shares table, not from the id. | G1 test 1 |
| 2 | Probe which ids exist | A missing doc and a forbidden doc return the same 404 with the same body. | G1 test 2 |
| 3 | Call the API directly / skip the UI | The UI is only a client. Every route checks the session and the grant on the server. | G1, G3 |
| 4 | No session | 401 on everything except register and login. | G1 |
| 5 | View-only user downloads | `download` requires `owner` or `download`; a `view` grant gets 403. | G3 |
| 6 | Grantee re-shares or self-upgrades | Sharing routes require owner or admin. | G3 |
| 7 | Non-owner shares, revokes or deletes by naming someone else's id | 404 if unrelated, 403 if they only hold a grant. | G3, G4 |
| 8 | Use a link or id after revoke | The grant row is deleted in a transaction, and the next request reads the DB. There are no bearer share tokens, so there is nothing that outlives a revoke. Responses are `no-store`. | G2 |
| 9 | Self-register as admin | Admin exists only from the `ADMIN_EMAIL` / `ADMIN_PASSWORD` env vars; registration always creates `user`. | test 6 |
| 10 | Admin overreach | Admin can share, revoke, delete and read audit. Admin cannot read file contents without a grant (least privilege). | G4 |
| 11 | Edit or delete audit via the app | No audit route accepts anything but GET. Non-GET calls return 404. | G5 test 2 |
| 12 | Edit or delete audit rows at the DB layer | SQLite triggers `RAISE(ABORT)` on UPDATE and DELETE. | G5 test 2 |
| 13 | Edit the DB file out-of-band (drop the trigger, then edit) | Each row stores `sha256(prev_hash + fields)`. `/api/audit/verify` (admin) recomputes the chain and reports the first broken `seq`. The test drops the trigger, forges a row and the chain breaks. | G5 test 2 |
| 14 | Gaps or duplicates in audit | The action and its audit row are written in one `BEGIN IMMEDIATE` transaction, so both happen or neither does. View and download are logged before bytes are sent. Denied attempts write nothing, so counts stay exact. | G5 test 1 |
| 15 | Audit lost when a doc is deleted | Audit has no FK to docs and stores `doc_owner_id`, so history survives deletion and the owner can still read it. | G5 test 1 |
| 16 | Stored XSS via an uploaded HTML/SVG file | Inline view only for pdf, png, jpeg, gif and text/plain. Everything else gets 415 for view and is served as `application/octet-stream` attachment. Files get `nosniff` and `CSP: sandbox`. | manual |
| 17 | Path traversal via filename | The original name is metadata only. On disk the file is a random hex name outside the web root. | by design |
| 18 | SQL injection | Every query is parameterised. Ids are pattern-checked first. | G1 test 1 |
| 19 | Password theft / brute force | scrypt with per-user salt. Login throttle of 10 per minute per email+IP. Equal work for unknown emails. | by design |
| 20 | Session theft / fixation / CSRF | Random 256-bit token, only its hash is stored. Cookie is HttpOnly, SameSite=Strict, Secure in production, 8h expiry, and a new token on every login. Mutations require an `X-Requested-With` header. | test 6 |
| 21 | Oversized upload | 10 MB cap enforced while streaming. | by design |

## Known limits
- A view-only user can see the content, so they can screenshot it. No web app can prevent that.
- An attacker with write access to the server could rewrite the whole chain from scratch. To close this, periodically copy the head hash from `/api/audit/verify` somewhere off-box.
- Failed logins are not audited, to keep "one entry per listed action" exact. The throttle covers brute force.
- There is no email verification and no password reset.
