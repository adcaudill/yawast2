# Next.js middleware lab

A minimal Next.js app (App Router) whose middleware sends visitors without
a `session` cookie from the dashboard (`/`) to `/login`, for
`apps.nextjs-middleware` (CVE-2025-29927): a request whose
`x-middleware-subrequest` header names the middleware skips it.

| Port | Next.js | Expected |
|---|---|---|
| 9851 | 15.2.2 | `app.nextjs.cve-2025-29927`: `/` served with `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` |
| 9852 | 15.2.3 | nothing |

```sh
docker compose -f test/labs/nextjs/compose.yaml up -d --build
python3 test/labs/nextjs/validate.py
docker compose -f test/labs/nextjs/compose.yaml down
```

The check asks again, with each header value Next.js's releases take, for
pages the scan saw redirected or refused, and reports one served with the
header and turned away again without it. GET requests only.
