# PROMPTS.md
Real, verifiable AI mistakes from this build:

1. **Test runner.** The AI wrote `node --test test/`, which failed with MODULE_NOT_FOUND on Node 22. It was caught on first run and fixed by pointing to the file.
2. **Nonsense assertion.** The AI wrote a meaningless line `assert.equal(await auditFor(...), undefined.constructor === 0 ? ...)` in the G5 test. I removed it with `sed` and kept the useful check, that the delete entry survives.
3. **Design choice the AI had to be steered on.** The brief mentions "share tokens". The safe design is no bearer tokens at all, so revoke cannot be bypassed. Authorisation is by session plus a DB grant.
4. **Admin ambiguity.** The brief lets admin share, revoke and delete, but it does not say admin can read contents. The AI chose least privilege and wrote a test for it. Change it if you disagree.

> **Add your own entries here.** Mistakes you spotted while reviewing, prompts that went wrong, what you changed. Only write what actually happened to you.
