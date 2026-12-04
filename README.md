# TrustVault
Zero dependencies. Needs Node >= 22.13.

    ADMIN_EMAIL=you@x.io ADMIN_PASSWORD='long-secret' npm start   # http://localhost:3000
    npm test

Deploy (Render / Railway / Fly): use the Dockerfile, attach a persistent volume at `/data`, set `ADMIN_EMAIL` and `ADMIN_PASSWORD`. Serve over HTTPS. Do not run multiple instances, because SQLite and the in-memory login throttle assume one process.
