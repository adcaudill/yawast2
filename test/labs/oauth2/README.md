# OAuth2 client credentials: scanning an API as a service account

[Keycloak](https://github.com/keycloak/keycloak) 26.2 as the authorization
server, issuing 20-second access tokens to the `scanner` client with the
client credentials grant, and a small Flask API that accepts only those
tokens: it checks the signature against Keycloak's JWKS, the expiry, and
the authorized party (`azp`). `/orders` reflects its `q` parameter
unescaped, as something for a signed-in scan to find. `/stats` (no token
needed) counts the distinct tokens the API accepted and the ones it refused.

```sh
docker compose -f test/labs/oauth2/compose.yaml up -d
cat > oauth2.yaml <<'YAML'
target: http://127.0.0.1:9011/
auth:
  accounts:
    - name: scanner
      oauth2:
        token-url: http://127.0.0.1:9010/realms/lab/protocol/openid-connect/token
        client-id: scanner
        client-secret: {env: LAB_CLIENT_SECRET}
YAML
LAB_CLIENT_SECRET=lab-client-secret-12345 yawast scan --config oauth2.yaml --profile app --rate 10
curl -s http://127.0.0.1:9011/stats
docker compose -f test/labs/oauth2/compose.yaml down
```

Clients: `scanner` / `lab-client-secret-12345` (the API's), and `other` /
`other-client-secret-12345` (valid at Keycloak; the API refuses its tokens).
Keycloak's console: `labadmin` / `Lab-admin-12345` at
http://127.0.0.1:9010/.

## Results

- A scan held to 10 requests a second, so that it outlasts several tokens,
  ran 39 seconds and used 3 tokens. Each was renewed before it expired
  ("the session's token was renewed 2 times before it expired"). The API
  refused none, the report is complete, and it finds the reflected
  cross-site scripting at `/orders`, behind the token.
- With `client-auth: body`, the client's credentials go in the form, and
  that works too. With the default, HTTP Basic is tried first and Keycloak
  accepts it.
- A wrong secret: "the token endpoint refused the request (401
  unauthorized_client): Invalid client or Invalid client credentials", and
  the scan goes on unauthenticated.
- The `other` client's token, which the API refuses: "the target refused
  scanner's OAuth2 token (401); check its scope and audience".
- The client secret isn't in the report or the trace file.

### A token from a command

The same scan as a `command` account, with `curl` fetching the token. Its
output is Keycloak's JSON token response, `access_token` and `expires_in`
included:

```yaml
auth:
  accounts:
    - name: scanner
      command:
        run: [curl, -sf, -u, "scanner:${LAB_CLIENT_SECRET}", -d, grant_type=client_credentials,
              "http://127.0.0.1:9010/realms/lab/protocol/openid-connect/token"]
```

It used 3 tokens, each run again before its `expires_in` ran out. The API
refused none, and the scan found the cross-site scripting.

### A single-page app over the API

`/app/` is a single-page app: its shell and script need no token, and its
API calls do (`/app/api/menu` gives the only link to `/app/reports`).
Scanning `http://127.0.0.1:9011/app/` with the OAuth2 account, the browser
sends the token with the app's API calls, so its link is drawn and the
reflected cross-site scripting at `/app/reports` is found. Before this
change, the browser had no token and the scan found nothing behind the
shell.
