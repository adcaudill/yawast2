# HTTP authentication: Basic, Digest, and NTLM

A small page (an index linking to `/search`, which reflects `q` unescaped,
as something for a signed-in scan to find), behind each kind of HTTP
authentication:

- **Apache httpd 2.4 in front of it:** `/digest/` with `mod_auth_digest`
  (MD5, `qop=auth`) and `/basic/` with `mod_auth_basic`.
- **The same page doing NTLM itself,** with
  [pyspnego](https://github.com/jborean93/pyspnego) as the acceptor (an NTLM
  implementation independent of yawast's). Each keep-alive connection is
  authenticated by its own handshake, as IIS does, and `/stats` counts the
  handshakes.

```sh
docker compose -f test/labs/http-auth/compose.yaml up -d
cat > ntlm.yaml <<'YAML'
target: http://127.0.0.1:9013/
auth:
  accounts:
    - name: alice
      ntlm: {user: 'LAB\alice', password: Ntlm-pass-12345}
YAML
yawast scan --config ntlm.yaml --profile app
docker compose -f test/labs/http-auth/compose.yaml down
```

Accounts:
- Digest (`http://127.0.0.1:9012/digest/`, realm `lab`): `ops` / `Digest-pass-12345`
- Basic (`http://127.0.0.1:9012/basic/`): `ops` / `Basic-pass-12345`
- NTLM (`http://127.0.0.1:9013/`): `LAB\alice` / `Ntlm-pass-12345`

## Results

- **Digest and Basic:** signed in, and found the reflected cross-site
  scripting behind the authentication. Digest's challenge is remembered, so
  each request after the first goes once.
- **NTLM:** signed in, and found the cross-site scripting. A 364-request
  scan took 3 handshakes, because the connection stays authenticated. The
  only 401s were the requests that are meant to go without credentials
  (before signing in, and the anonymous-access and WebSocket checks).
- **What the lab caught, now fixed:**
  - The first NTLM signer (go-ntlmssp's Negotiator) left a 401's body unread
    while it started the handshake. Limited to one connection, it waited for
    one that never came free. yawast now reads each response before sending
    the next, so a handshake's three requests share a connection.
  - `http.forbidden.bypass` reported the target as an access-control bypass.
    Fetched before signing in, it was a 401; fetched again signed in, it was
    a 200. A refused page is now asked for again as it was before any bypass
    is tried, and refusals from before the scan had its session no longer
    count.
- No password is in a report.

### A single-page app behind each

Under `spa/` (`/digest/spa/`, `/basic/spa/`, and `/spa/` on the NTLM
server), a single-page app: its shell loads `app.js`, which draws the only
link to `spa/report` from `spa/api/menu`. Only a browser that renders it
with the credentials finds the report.

| Behind | yawast before this change | yawast now |
|---|---|---|
| Digest (`/digest/spa/`) | nothing beyond the shell | the report's reflected cross-site scripting |
| Basic (`/basic/spa/`) | nothing beyond the shell | the report's reflected cross-site scripting |
| NTLM (`/spa/`) | nothing beyond the shell | the report's reflected cross-site scripting |

Restarting the `app` and `ntlm` containers can hand the app's address to
the NTLM server, so Apache proxies to it. Restart `httpd` after them.
