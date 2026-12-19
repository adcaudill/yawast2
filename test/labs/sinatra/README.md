# Sinatra lab

A small Sinatra site in production (`app.rb`, on Puma), whose account
page redirects to sign in, for the generic `http.host-header`.

| Port | Sinatra | Expected |
|---|---|---|
| 10641 | 4.0.0 (CVE-2024-21510) | `http.host-header.reflected`, X-Forwarded-Host and Host: `/account` redirects to the forged host |
| 10642 | 4.1.0, `host_authorization` with `permitted_hosts` set | nothing (403 for a forged host) |

```sh
docker compose -f test/labs/sinatra/compose.yaml up -d --build
python3 test/labs/sinatra/validate.py
docker compose -f test/labs/sinatra/compose.yaml down
```

Sinatra builds a redirect's absolute URL from the request's host, which
Rack takes from X-Forwarded-Host: behind a cache, or in a link mailed,
the redirect goes to the attacker's host. 4.1.0's fix is host
authorization (Rack::Protection::HostAuthorization), which is on by
default only in development: in production 4.1.0 redirects to a forged
host exactly as 4.0.0 does until `permitted_hosts` is set, so the fixed
side here sets it. 4.0.0 needs Rack 3.1 (it calls `Rack::Logger`, which
Rack 3.2 dropped).
