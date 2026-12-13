# Keycloak: an authenticated scan of a Java identity server's console

[Keycloak](https://github.com/keycloak/keycloak) 26.2 (Java, Quarkus;
OpenID Connect and SAML sign-in, an administration console that is a
single-page app over a REST API with bearer tokens) on PostgreSQL, for an
authenticated scan of the console as the master realm's administrator.

```sh
docker compose -f test/labs/keycloak/compose.yaml up -d
test/labs/keycloak/setup.sh          # realm "lab": a client, a role, a group, alice
test/labs/keycloak/snapshot.sh > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9008/ --level intrusive \
  --enable inject.dom.browser --login-user scanadmin --login-url http://127.0.0.1:9008/admin/master/console/ --trace trace.jsonl
test/labs/keycloak/snapshot.sh > after.txt && diff before.txt after.txt
docker compose -f test/labs/keycloak/compose.yaml down -v
```

Accounts: `scanadmin` / `Scan-pass-12345` (master's administrator) and, in
realm `lab`, `alice` / `Alice-pass-12345`. `snapshot.sh` prints realms and
their settings, clients (secrets hashed), users (credentials hashed), role
and group memberships, roles, groups, identity providers, required actions,
authentication flows, and components.

### A recorded sign-in

`login.recording.json` is a Chrome DevTools Recorder recording of signing
in to the console, with `${user}` and `${password}` in place of what was
typed. Replayed as a `script` account, it signs in through Keycloak's own
sign-in page (an OpenID Connect redirect) and back:

```yaml
target: http://127.0.0.1:9008/
auth:
  accounts:
    - name: scanadmin
      script: {recording: test/labs/keycloak/login.recording.json, user: scanadmin, password: {env: KC_PASSWORD}}
```

The scan signed in (`method: script`), with the console's bearer token and
Keycloak's session cookies. When the session was lost, it signed in again by
replaying the recording.

## Results

The sign-in (a redirect to Keycloak's own OpenID Connect form) and the
console (54 hash routes, 65 pages rendered, its list APIs tested with the
bearer token) worked, and a scan changed nothing: the console's forms were
submitted with their requests held, and its token endpoint was held.

What the lab found and fixed (see the changelog):

- **Detailed errors that weren't**: `/admin/serverinfo`, a 200 JSON answer,
  names its database driver, and its LDAP provider's template holds
  `ou=groups,dc=example`. A match in a successful JSON answer counts only
  in an error's field now, and one finding was 800 KB (the match ran to the
  end of a line of minified JSON): matches are capped.
- **URLs without their host** (`http:/admin/realms`) in the trace and
  evidence, for paths sent as is.

Not covered: realms other than the one the console opens in (`lab` is
listed in the realm switcher, not linked), and the details pages of users
and clients (their links appear after the lists load).

Findings: values in local storage, a CSP without a script restriction, and
missing headers.
