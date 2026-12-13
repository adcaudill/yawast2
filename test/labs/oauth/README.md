# OAuth 2.0 and OpenID Connect flows

Keycloak is the provider, with a realm (`shop`) of three clients configured
from strict to careless. A real application signs in through each one.

| App | Port | Keycloak client | Configured |
|---|---|---|---|
| Grafana 12.2 | 9030 | `grafana` | its exact redirect URI, S256 PKCE required |
| Gitea 1.24 | 9031 | `gitea` | `http://127.0.0.1:9031/*`, implicit flow and password grant on |
| oauth2-proxy 7.12 | 9032 | `proxy` | any redirect URI (`*`) |

```sh
docker compose -f test/labs/oauth/compose.yaml up -d
test/labs/oauth/setup.sh        # Gitea's auth source for Keycloak
yawast scan http://127.0.0.1:9031/ --checks 'recon.*,discovery.crawl,auth.oauth'
docker compose -f test/labs/oauth/compose.yaml down -v
```

Keycloak's administrator is `siteadmin` / `Siteadmin-pass-12345`; the
realm's user is `alice` / `Alice-pass-12345`. The browser reaches Keycloak
at 127.0.0.1:9022, and each application does too: a socat sidecar in its
network namespace forwards 127.0.0.1:9022 to the keycloak container.

## Results

| App | Found |
|---|---|
| Grafana | nothing |
| Gitea | `redirect-uri-loose` (an extra path), `implicit`, `pkce-missing`, `pkce-plain` |
| oauth2-proxy | `redirect-uri` (another host, the host as a prefix, userinfo), `redirect-uri-loose` (a subdomain, another port, an extra path, path traversal), `pkce-missing`, `pkce-plain` |

- Each flow was found from the application's own sign-in. Grafana's and
  oauth2-proxy's sign-in pages redirect to Keycloak. Gitea's "Sign in
  with keycloak" link redirects there too.
- The `gitea` client's wildcard (`/*`) let a code go to any path on Gitea
  (an extra path). Keycloak refused `..` in it.
- Gitea and oauth2-proxy send no PKCE challenge. Keycloak took a plain one
  for both of their clients. For Grafana's client it refused plain, since
  the client requires S256.
- Keycloak's metadata lists the password grant and plain PKCE whatever a
  client allows. So both are tried with the client the scan saw, not taken
  from the metadata. The password grant is on for the `gitea` client, but
  that client is confidential. Without its secret the token endpoint
  answers `invalid_client`, which shows nothing, so it isn't reported.
- Keycloak's sign-in page carries a different `session_code` in each
  answer, and two samples don't show it. So an accepted redirect URI is
  judged by the page's status, title, form actions, and field names, as
  well as by comparing the pages.
- BookStack was tried as a fourth client but refuses an `http://` issuer.
  Its sign-in starts with a posted form, which the unit test covers.

## End to end

`auth.oauth-flow` needs an account that signs in through Keycloak. Point
a form account at the client's SSO start page:

```yaml
target: http://127.0.0.1:9030/
auth:
  accounts:
    - name: alice
      form: {user: alice, password: Alice-pass-12345, url: "http://127.0.0.1:9030/login/generic_oauth"}
```

(Gitea: `/user/oauth2/keycloak`; oauth2-proxy: `/oauth2/start`; Keycloak's
own account console: `/realms/shop/account/`.)

```sh
yawast scan --config alice.yaml --checks 'recon.*,discovery.crawl,auth.login,auth.oauth,auth.oauth-flow' --level intrusive
```

| Client | Found |
|---|---|
| Grafana | nothing: it sends PKCE and checks state, and Keycloak refused a reused code |
| Gitea | `code-injection` |
| oauth2-proxy | `code-injection` |
| Keycloak's account console | nothing. It's a public client with S256 required. Keycloak refused a code exchanged without its verifier, and one exchanged twice. The callback tests can't be judged: the account console signs in by script, on Keycloak's own host. |

Gitea and oauth2-proxy send no PKCE challenge, so a code issued for one
browser's sign-in finished another browser's sign-in, one that browser
started itself with its own state. Whoever steals a code (from a leaky
redirect URI, a Referer, a log) is signed in as the user.
