# LDAP injection lab

Applications that build LDAP search filters from input, for validating
`inject.ldap` and `auth.ldap-login`. One OpenLDAP directory
(`dc=example,dc=org`: alice, bob, carol, dave, and erin, each with the
password `<uid>-pass`) serves them all. Six apps of our own, one per LDAP
library, concatenate values into filters of different shapes, each with a
safe twin under `/safe/` that escapes them. Two open-source applications
with published LDAP injections are run with their fixes.

| Service | Port | What |
|---|---|---|
| php | 8870 | PHP `ldap_search`: people search `(&(objectClass=inetOrgPerson)(\|(cn=*q*)(mail=*q*)))` (errors shown), profile `(uid=…)` (errors hidden), sign-in `(&(objectClass=person)(uid=…))` saying whether it found the account; `/safe/`: `ldap_escape` |
| python | 8871 | Flask and ldap3: staff `(&(objectClass=inetOrgPerson)(ou=…))` (a generic 500 on errors), JSON API `(uid=…)` (errors returned); `/safe/`: `escape_filter_chars` |
| java | 8872 | JNDI on Tomcat 9: people `(&(objectClass=person)(title=…))`, exceptions shown; `/safe/`: a filter template with arguments |
| node | 8873 | Express and ldapjs: `(\|(uid=…)(givenName=…))`, errors as JSON; `/safe/`: ldapjs filter objects |
| go | 8874 | go-ldap: `(&(objectClass=inetOrgPerson)(givenName=…))`, errors shown; `/safe/`: `ldap.EscapeFilter` |
| dotnet | 8875 | ASP.NET Core 8 and System.DirectoryServices.Protocols: `(mail=…)`, exceptions shown; `/safe/`: RFC 4515 escaping |
| moonraker-093 | 8880 | [Moonraker](https://github.com/Arksine/moonraker) 0.9.3 with its `ldap` component: GHSA-3jqf-v4mv-747g (CVE-2026-24130) |
| moonraker-0100 | 8881 | Moonraker 0.10.0, fixed |
| thunderdome-1162 | 8882 | [Thunderdome](https://github.com/StevenWeathers/thunderdome-planning-poker) 1.16.2 with LDAP sign-in: GHSA-26cm-qrc6-mfgj (CVE-2021-41232) |
| thunderdome-1163 | 8883 | Thunderdome 1.16.3, fixed |

## Running it

```sh
docker compose -f test/labs/ldap/compose.yaml up -d --build
python3 test/labs/ldap/probe.py "$(which yawast)"
docker compose -f test/labs/ldap/compose.yaml down
```

`probe.py` scans each service at `--level intrusive` (sign-ins and the APIs
are POSTs) and compares the findings with [expected.json](expected.json):
our apps from their home pages; the JSON APIs with an OpenAPI description
([openapi/](openapi/)); Moonraker knowing no account, and with
`--username alice`; Thunderdome signed in as alice (`--login-user`,
`--login-check-url /api/battles`: it is a single-page app, so no page
shows whether a request is signed in; Chrome or Chromium is needed).

## What it showed

| service | found | how |
|---|---|---|
| php: search | certain | `)(` appended: "ldap_search(): Search: Bad search filter" |
| php: profile | certain | `\61lice` finds alice and `\71lice` nobody (only an LDAP filter decodes the escape); `alic*` finds alice (errors are hidden, so no condition shows) |
| php: sign-in | certain | `a*)(objectClass=*` says the password is wrong (an account found) and `a*)(!(objectClass=*)` that there's no account, twice; the empty username field was given `*`, then letters, to find an account |
| python: staff | certain | a condition (errors are a generic 500) |
| python: API | certain | `LDAPInvalidFilterError` |
| java | certain | `InvalidSearchFilterException` |
| node | certain | a condition: in an OR, the true one finds everybody and the false one what the value does (ldapjs doesn't decode `\61`) |
| go | certain | "Filter Compile Error" |
| dotnet | certain | "The search filter is invalid." |
| moonraker-093 | certain | a condition: "LDAP User '…' Not Found" against "LDAP authentication failed" (an account found), from `a*` when no account is known, or from `alice` |
| moonraker-0100 | - | every failure is "Unauthorized" |
| thunderdome-1162 | certain | signed in as `alic*@example.org` with alice's password (twice), not as `alic@example.org`, and as `\61lice@example.org` |
| thunderdome-1163 | - | |

The safe twins give nothing.

- Thunderdome answers every failed sign-in with an empty 401: without an
  account's password nothing shows from outside. So does
  [SuiteCRM](https://github.com/SuiteCRM/SuiteCRM/security/advisories/GHSA-26vx-rj47-x599)
  (CVE-2026-33289) before 7.15.1, which isn't in the lab: it searches for
  the name, binds, and then looks the name up in its own database, so a
  wildcard name signs in only where it creates users from the directory.
  `auth.ldap-login` covers this kind of sign-in, given an account.
- Thunderdome's sign-in field is an email input, which browsers refuse a
  `\` in: the escape is sent by replaying the browser's sign-in request with
  the name changed.
- Moonraker's ldap3 checks filter values against the schema, so a false
  condition naming a random object class is an error, not a miss:
  `(!(objectClass=*))` is false without naming anything.
- Moonraker asks for `memberOf`, so the directory has the memberof overlay.
- Substring filters (`cn=*q*`) can't take a wildcard: `**` is a filter
  error, which is how they show.
