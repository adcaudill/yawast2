# How yawast compares to commercial DAST

`comparison.md` sets yawast beside the open-source scanners, with Burp as the
standard. This file does the same for the commercial DAST products sold for
use in CI/CD pipelines: what they test, how they fit a pipeline, where yawast
is behind, and where it goes further than any of them.

## The tools

| Tool | Vendor | How it runs in CI | Licensing (as published) | Why it's here |
|---|---|---|---|---|
| **yawast** | open source | One binary or container; the scan runs where you run it | Free (MIT) | 210 checks, 578 rules |
| **Burp Suite DAST** | PortSwigger | Docker scan container and GitHub Action; needs a Burp Suite DAST server or a licence key | Quote-only subscription; unlimited users and sites, scanning sold by the hour to unlimited | The standard: Burp Scanner, run unattended |
| **Invicti** | Invicti (Netsparker; Acunetix is now "Invicti Web + API") | `invicti/scan-cli` container that drives a scan on Invicti's platform (SaaS or on-prem) | Per FQDN per year, quote-only; no free tier | The large enterprise scanner, with proof-based confirmation |
| **StackHawk** | StackHawk | HawkScan (Docker or binary) runs beside the app; results go to StackHawk's platform | $10 per user per month (Wingman, 50 scans each), or custom; 14-day trial | Developer-first, built on ZAP |
| **Bright** | Bright Security (NeuraLegion) | CLI and GitHub Actions start scans in Bright's cloud; a "Repeater" relays to internal targets | ~$48k a year per concurrent engine (AWS Marketplace); no free tier | Developer-first, CI-native, with AI pentesting add-ons |
| **Escape** | Escape Technologies | Open-source CLI and Action start scans in Escape's cloud; a private-location agent for internal targets | Quote-only; no free tier | API and GraphQL depth, multi-user access control |
| **Snyk API & Web** | Snyk (Probely, acquired 2024) | `probely` CLI (alpha) starts scans in Snyk's cloud; an agent tunnels to internal targets | Free: one app, monthly; Enterprise about $3 per target per day | DAST in the Snyk platform |

Read 2026-12-16, from each vendor's documentation, vulnerability lists, and
changelogs (see [Sources](#sources)).

Left out: suites where DAST is one module of an enterprise platform and the
CI story is the platform's (Rapid7 InsightAppSec, Veracode DAST, Checkmarx
DAST, HCL AppScan, Qualys WAS, OpenText Fortify WebInspect), and attack
surface services that aren't run from a pipeline (Detectify). Acunetix shares
Invicti's engine and is covered by its column.

### Reading the tables

- ✅ documented, in the product's normal use.
- 🟡 partly: narrower, an add-on or extension, off by default, or only in a
  separate product (an AI pentest module, an attack surface module). The note
  says which.
- ❌ the documentation shows it isn't offered.
- ❔ nothing public either way. Commercial vendors publish less than open
  source projects; ❔ is not a ❌.
- **Next** is yawast's to-do, as in `comparison.md`: **P1**, **P2**, **P3**,
  with effort **S**, **M**, or **L**.

A ✅ means a documented test of the class, not equal depth: vendors rarely say
which techniques or contexts a test covers. For Burp, ✅ is an issue type in
Burp Scanner's list; BApp extensions and BChecks that Burp Suite DAST can load
are 🟡.

## Summary

| Topic | yawast | Strongest commercial | Where yawast stands |
|---|---|---|---|
| [Running in a pipeline](#running-in-a-pipeline) | One binary, no account, nothing leaves your network; SARIF, JUnit, Markdown, HTML; baselines; ignore rules with expiry | Burp (JUnit, thresholds), StackHawk (SARIF, PR comments) | **Ahead**: the only one that scans without a vendor account and keeps results local, and the only one with both baselines and expiring ignore rules |
| [Finding what to test](#finding-what-to-test) | Crawl, SPA rendering, OpenAPI, GraphQL, SOAP, gRPC, path IDs, cookies, headers, hidden parameters | Invicti, Burp | **Behind**: no Postman or HAR import, which most of them have; ahead on gRPC |
| [Signing in](#signing-in) | Forms, two-step, recorded, TOTP, passkeys, OAuth2, commands, Digest, NTLM, client certificates, magic links, many accounts with roles | Burp, Escape | Level; ahead on passkeys (with Burp), inboxes you own, and accounts the scan registers; behind on request signing |
| [Server-side injection](#server-side-injection) | 20+ classes, confirmed before reported, out of band | Invicti, Burp | Level with the best; ahead on ReDoS, CSV injection, and second-order SQL injection's depth |
| [XSS and client side](#xss-and-client-side) | Reflected, stored, DOM, CSTI, prototype pollution, WebSockets, data sent to third parties | Burp, Invicti | Level; **ahead** on WebSockets and third-party data leaks |
| [Authentication and sessions](#authentication-and-sessions) | Enumeration, CSRF, JWT, known framework secrets, fixation, sign-out, lockout, reset, MFA, OAuth, SAML, password policy, default credentials | Escape (mostly in its AI pentest product) | **Far ahead**: most of this isn't in any commercial scanner's DAST |
| [Access control](#access-control) | Anonymous access, cross-account (pages and APIs), roles, 403 bypass, spec-declared security | Escape, StackHawk | Level; ahead outside APIs (the others need an OpenAPI or GraphQL schema) |
| [HTTP and infrastructure](#http-and-infrastructure) | Smuggling (H1, H2), desync, cache poisoning and deception, uploads, CORS | Burp, Invicti | Level with Burp and Invicti; far ahead of the rest |
| [APIs and GraphQL](#apis-and-graphql) | Introspection, suggestions, IDEs, batching, depth, CSRF; responses against the spec | Escape, Invicti | Level on GraphQL; ahead on spec conformance; behind on rate limits |
| [Exposure and known vulnerabilities](#exposure-and-known-vulnerabilities) | Files, secrets, ~292 CVE probes, 24 products by version, Retire.js | Invicti (~15,900 known-vulnerability entries) | **Far behind on CVE breadth** |
| [TLS, DNS, SSH, and the network](#tls-dns-ssh-and-the-network) | Full TLS, DNS and mail, SSH, ports | Escape, Invicti (TLS) | **Ahead**: only Escape comes near, in its attack surface module |
| [Reporting and compliance](#reporting-and-compliance) | HTML, PDF, 7 compliance schemes, MCP | Invicti, Escape (more schemes, dashboards, ticketing) | Behind on ticketing and dashboards; level on schemes that matter |
| [Beyond the scanner](#beyond-the-scanner) | MCP servers | Escape, Bright, Invicti | **Behind**: LLM testing, AI pentesting, IAST, diff-scoped scans; **ahead** on MCP servers |

## Running in a pipeline

The biggest difference isn't a check. Every commercial tool here is a service:
the scanner reports to (and usually runs in) the vendor's cloud, needs an
account and an API key, and keeps the results there. yawast is a program.

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Scans without a vendor account | ✅ | ❌ licence key | ❌ | ❌ API key | ❌ | ❌ | ❌ | – |
| Scan engine runs in the pipeline | ✅ | ✅ | ❌ drives the platform | ✅ | ❌ cloud engine | ❌ cloud engine | ❌ cloud engine | – |
| Results stay on your machines | ✅ | 🟡 self-hosted server | 🟡 on-prem edition | ❌ | ❌ | ❌ | ❌ | – |
| Internal targets | ✅ runs where you run it | ✅ | ✅ agents | ✅ | 🟡 relayed through Repeater | 🟡 tunnel agent | 🟡 tunnel agent | – |
| Free to use | ✅ | ❌ | ❌ | ❌ trial | ❌ | ❌ | 🟡 one app, monthly | – |
| Official GitHub Action | ✅ | ✅ | 🟡 example YAML | ✅ | ✅ | ✅ | ✅ | – |
| SARIF | ✅ with rule pages | ❌ | ❔ | ✅ | ✅ | 🟡 UI export | ❔ | – |
| JUnit | ✅ | ✅ | ❔ | ❌ | ❔ | ❔ | ❔ | – |
| Fail on severity (exit code) | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 your script | 🟡 your script | – |
| Fail only on new findings (baseline) | ✅ `--baseline` | 🟡 dashboard only | 🟡 excludes ignored | 🟡 triaged excluded | 🟡 delta scope | 🟡 states persist | 🟡 incremental scope | – |
| Ignore rules with a reason and expiry | ✅ in the repository | 🟡 no expiry | 🟡 no expiry | 🟡 no expiry | 🟡 no reason | 🟡 no expiry | ✅ accepted risk expires | – |
| Job summary or PR comment | ✅ job summary | 🟡 | ❔ | ✅ PR comments, status | 🟡 STAR agent | ❔ | ❔ | P3 S: a PR comment |
| Settings in the repository | ✅ `--config` | ✅ | 🟡 targets in the platform | ✅ `stackhawk.yml` | 🟡 | 🟡 per-run overrides | 🟡 | – |
| Scan only what a change touched | ❌ | ❌ | 🟡 incremental | ❌ | 🟡 delta scan | ✅ maps the diff to routes | 🟡 incremental | P3 M |
| MCP server for agents | ✅ `yawast mcp`, accounts by name | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | – |

## Finding what to test

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Crawl links and forms | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| JavaScript apps in a browser | ✅ renders app shells, router tables, API calls; submits forms at intrusive | ✅ | ✅ | 🟡 AJAX spider, off by default | ✅ | ✅ | ✅ | – |
| API calls read from scripts | ✅ the calls the code builds, chunks included; GETs fetched, writes listed | 🟡 URLs written whole | ❔ | ❔ | ❔ | ✅ API discovery from front-end code | ❔ | – |
| OpenAPI and Swagger | ✅ found or given; real records and accepted values in place of made-up ones | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| GraphQL | ✅ introspection or SDL, input objects' fields too | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| SOAP and WSDL | ✅ found, `?wsdl`, or given | ✅ | ✅ | ✅ | ❔ | 🟡 discovered only | ❔ | – |
| Postman collections | ❌ | ✅ | ✅ | 🟡 newman through its proxy | ✅ | ✅ | ✅ also Bruno | **P1 S** |
| HAR files | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❔ | **P1 S** |
| Burp or proxy traffic | ❌ | ✅ | ✅ Burp | 🟡 proxy discovery | ❔ | ❔ | ❔ | **P1 S** (in `comparison.md`) |
| gRPC | ✅ native and gRPC-Web; reflection, `.proto`, descriptor sets, or the app's own calls without a schema | ❌ (manual BApps) | 🟡 `.proto` import, one service a scan | ✅ reflection, descriptor sets | 🟡 gRPC-Web from traffic, no schema | 🟡 discovered only | ❌ | – (`test/labs/grpc`) |
| JSON-RPC | ✅ OpenRPC, `system.listMethods`, captured calls; products (Ethereum, aria2, Kodi, Bitcoin Core, Transmission) | ❌ | ❌ | ✅ OpenRPC, `rpc.discover`; fuzzing (2.0 only) | ❌ | ❌ | ❌ | – (`test/labs/jsonrpc`) |
| Hidden parameters | ✅ batches of common and site-wide names | ❔ | ❔ | ❌ | ❔ | ❔ | ❔ | – |
| Cookies and headers as inputs | ✅ where the app reads them | ✅ | ✅ | ✅ | ❔ | ❔ | ❔ | – |
| Specs generated from source code | ❌ | ❌ | ❌ | 🟡 connected repositories (paid) | ❔ | 🟡 | 🟡 AI, from a linked repository | – (a scanner's input, not its job) |
| API gateways (Apigee, AWS, Azure) | ❌ | ✅ bulk import | ❔ | ❔ | ❔ | ❔ | ❔ | P3 S |

## Signing in

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Login form | ✅ found automatically; one page or two steps; a separate administration sign-in | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Recorded or scripted login (SSO) | ✅ Chrome Recorder recordings or YAML steps | ✅ also AI-recorded | ✅ | 🟡 scripts you write | ✅ | ✅ Playwright or AI | ✅ also AI | – |
| TOTP | ✅ | ✅ | ✅ | ❔ | ✅ | ✅ | ✅ | – |
| Passkeys | ✅ Chrome's virtual authenticator | ✅ | ❔ | ❔ | ❔ | ❔ | ❔ | – |
| OAuth2 client credentials | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 | – |
| Token from a command | ✅ any program | ❔ | 🟡 sandboxed scripts | ✅ | 🟡 Repeater scripts | 🟡 cURL presets | 🟡 collection scripts | – |
| Emailed codes and magic links | ✅ an inbox you own (IMAP, POP3) or interactsh | ❔ | ❔ | ❔ | 🟡 Bright's inboxes, codes only | ✅ Escape's inbox | 🟡 a poller you build | – |
| Lost session, signed in again | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Several accounts with roles | ✅ any number, every check | 🟡 one per scan, no comparison | 🟡 two users and an admin, APIs only | ✅ needs OpenAPI | 🟡 AI pentest module | ✅ | 🟡 a second user, APIs only | – |
| Accounts the scan registers itself | ✅ up to five, by sign-up or by an administrator's invitation, confirmed through the inbox | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | – |
| Secrets from a vault | ✅ 1Password, environment, files | ❔ | ✅ Vault, Azure Key Vault | ✅ environment | ❔ | ❔ | ✅ credentials manager | P3 S: HashiCorp Vault |
| mTLS client certificates | ✅ PEM or PKCS#12, every check and the browser; servers taking any certificate reported | ❔ | ❔ | ✅ | ✅ smart cards too | ❔ | ✅ | – |
| Request signing (AWS SigV4, HMAC) | ❌ | ✅ SigV4, Hawk, EdgeGrid, OAuth 1.0a | 🟡 scripts | 🟡 scripts | 🟡 scripts | ❔ | ✅ | P2 M |

## Server-side injection

| Class | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| SQL injection | ✅ error, boolean, time, out of band, second-order | ✅ all five | ✅ no second-order | ✅ no OOB, no second-order | ✅ | ✅ no OOB | ✅ | – |
| NoSQL injection | ✅ operators, login bypass, `$where` | ❌ | ✅ | ✅ | ✅ | ✅ | 🟡 MongoDB | – |
| OS command injection | ✅ output, time, out of band; argument injection into rsh/ssh | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Code injection | ✅ PHP, JavaScript, Python, Ruby, Perl | ✅ | ✅ | 🟡 ASP only | 🟡 server-side JavaScript | ❌ | ✅ | – |
| Template injection | ✅ 8 syntaxes in band, 14 engines blind | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Expression language | ✅ SpEL, OGNL, Jakarta EL, MVEL, JEXL; SpEL in parameter names (Spring Data's property paths) | ✅ | ✅ | 🟡 generic | ❔ | ❌ | 🟡 two CVEs | – |
| XXE | ✅ in band, error, out of band; bodies and parameters holding XML; XOP includes in MTOM | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| LDAP and XPath injection | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | 🟡 XPath | – |
| SSI and ESI | ✅ both | ✅ | 🟡 ESI | 🟡 SSI | ❔ | ❌ | ❔ | – |
| Insecure deserialization | ✅ Java, .NET, Python, PHP, Ruby, Node.js, typed JSON | 🟡 passive, and a BApp | ✅ | 🟡 passive | ❔ | 🟡 ViewState | 🟡 PHP | – |
| CRLF injection | ✅ | ✅ | ✅ | ✅ | ❔ | ✅ | ✅ | – |
| Path traversal and file inclusion | ✅ LFI (read, created, or only shown to exist), RFI by `data:` URL, static file handlers (a listing of /etc too, Apache's rewrite truncation), and recognized products' own directories | ✅ (RFI by OOB load) | ✅ | ✅ | ✅ | 🟡 no RFI | ✅ | – |
| SSRF | ✅ in band, out of band, headers, cloud metadata | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Out-of-band server | ✅ interactsh, public or self-hosted, opt-in | ✅ Collaborator, self-hostable | ✅ self-hostable on-prem | 🟡 undocumented server | 🟡 undocumented | 🟡 hosted, HTTP only | 🟡 hosted | – |
| Log4Shell and Text4Shell | ✅ both | 🟡 BApps | ✅ | 🟡 Log4Shell, plan-gated | ❔ | 🟡 Log4Shell | 🟡 Log4Shell | – |
| Email header injection | ✅ proved through the inbox | ✅ | ✅ | ❌ | ✅ | ❌ | ❔ | – |
| Mass assignment | ✅ captured JSON updates, restored after | 🟡 BApp | 🟡 Rails only | 🟡 passive | ✅ | ✅ | ❔ | – |
| Server-side prototype pollution | ✅ `dangerous` | 🟡 BCheck example | 🟡 not said which side | ❌ | ❔ | ❌ | ❔ | – |
| ReDoS | ✅ `intrusive` | ❌ | ❔ | ❌ | 🟡 code fuzzing product | ❌ | ❔ | – |
| CSV formula injection | ✅ | ❌ | ❌ | ❌ | ❔ | ❌ | ❔ | – |
| Format string, type confusion, JSON injection | ✅ | ❔ | ❔ | ❔ | ❔ | ❔ | ❔ | – |
| SAML attacks (signature exclusion, XSW) | ✅ signature removed, key from KeyInfo, three wrapping placements, comment in the NameID, replay; intrusive, signed in through the IdP | ❔ | ✅ | ❔ | ❔ | ❔ | ❔ | P3 M: wrapping a signed Response, encrypted assertions |

## XSS and client side

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Reflected XSS | ✅ parameters, headers, PATH_INFO | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Stored XSS | ✅ Markdown and BBCode too; blind with `--oob` | ✅ | ✅ | 🟡 JSON only | ✅ | ✅ | ✅ | – |
| DOM XSS | ✅ static taint and in the browser | ✅ 40+ DOM issue types | ✅ | ✅ | 🟡 | ❔ | ❔ | – |
| Client-side template injection | ✅ AngularJS, Vue | ✅ | ✅ | ❌ | ❔ | 🟡 | ❔ | – |
| Client-side prototype pollution | ✅ in the browser | ✅ | ✅ | ❌ | ✅ | ✅ | ❔ | – |
| WebSockets | ✅ cross-site hijacking, `ws://`, authentication, tokens in URLs, after sign-out | 🟡 URL poisoning only | ❔ | ❔ | ❔ | 🟡 `ws://` only | ❔ | – |
| DOM clobbering | 🟡 tentative, static | ❌ | ❔ | ❌ | ❔ | ❌ | ❔ | – |
| Data sent to analytics and session replay | ✅ passwords, tokens, personal data, by vendor | 🟡 Referer leaks | ❔ | 🟡 Referer leaks | ❔ | ❌ | ❔ | – |

## Authentication and sessions

This is where yawast is furthest ahead. Commercial scanners treat signing in
as setup, not as something to test; Escape and Bright test some of it, but
mostly in their separate AI pentest products.

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| User enumeration | ✅ responses and timing; sign-in, reset, registration | ❌ | 🟡 per product | ❌ | 🟡 IDs, for BOLA | ✅ | ❔ | – |
| CSRF, token not validated | ✅ also predictable tokens, and JSON APIs that take `text/plain` | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 missing token only | – |
| JWT attacks | ✅ forgery, `none`, embedded keys, `kid`, `jku`, expiry, 100,000 secrets | ✅ | ✅ | 🟡 `none`, weak secrets | ✅ | ✅ | ✅ | – |
| Known framework secrets (Flask, Express, Laravel, Rails, ASP.NET machineKey, Symfony) | ✅ verified offline (Symfony by a harmless signed fragment) | ❔ | 🟡 ViewState | ❔ | ❔ | ❔ | ❔ | – |
| Session fixation | ✅ | ❌ | ✅ | ❌ | ❔ | 🟡 AI pentest | ❔ | – |
| Session valid after sign-out | ✅ and its WebSockets | ❌ | ❔ | ❌ | 🟡 MCP only | 🟡 AI pentest | ❔ | – |
| Idle timeout | ✅ opt-in | ❌ | ❔ | ❌ | ❔ | ❔ | ❔ | – |
| Predictable or short session tokens | ✅ | ❔ | ❔ | ❔ | ❔ | ❔ | ❔ | – |
| Password policy (NIST SP 800-63B-4) | ✅ | ❌ | ❔ | ❌ | ❔ | ❌ | ❔ | – |
| Default credentials | ✅ per product and generic, under lockout limits | ❌ | ✅ | ❌ | ✅ | ✅ | ❔ | – |
| Account lockout | ✅ also races and header bypasses | ❌ | ❔ | ❌ | ❔ | 🟡 AI pentest | ❔ | – |
| Password reset | ✅ token reuse, races, rate limits, Host poisoning, notifications | 🟡 Host poisoning (BApp) | ❔ | ❌ | ❔ | ❌ | ❔ | – |
| Two-factor flaws | ✅ bypass (pages, API, other ways in, another account's code), reuse, races, limits, remembered devices, emailed codes, reset bypass | ❌ | ❔ | ❌ | ❔ | 🟡 AI pentest | ❔ | – |
| OAuth and OpenID Connect | ✅ redirect URIs, state, PKCE, grants, client registration, full flows | 🟡 BApp | ❔ | ❌ | ❔ | 🟡 AI pentest | ❔ | – |
| Email changes, registration, account deletion | ✅ on accounts the scan registers | ❌ | ❔ | ❌ | ❔ | ❔ | ❔ | – |

## Access control

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| One user reaching another's records (BOLA) | ✅ pages and APIs | 🟡 BApp | 🟡 APIs only | ✅ needs OpenAPI | ✅ | ✅ | 🟡 APIs only | – |
| A user reaching admin functions (BFLA) | ✅ roles, both directions | 🟡 BApp | 🟡 APIs only | ✅ | 🟡 | ✅ | ❔ | – |
| Signed-in pages served without a session | ✅ | ✅ | ❔ | 🟡 APIs | ❔ | ✅ | ❔ | – |
| API operations that don't require their documented security | ✅ | ❔ | ❔ | ✅ | ❔ | ✅ | ❔ | – |
| Rules written by the user | ❌ | ✅ BChecks | ✅ JavaScript checks | ✅ scripts | ❔ | ✅ natural language, a DSL | ❔ | P2 M: the declarative check format (`comparison.md`) |
| 403 bypass | ✅ also pages that redirect to sign in, through an open directory's `../`, a path in the Host header (Starlette's BadHost), and HEAD past GET/POST constraints | ❌ | ❔ | ✅ | ❔ | ❌ | ❔ | – |

## HTTP and infrastructure

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Request smuggling, HTTP/1.1 | ✅ `intrusive`; CL.0 (HAProxy CVE-2021-40346) at `dangerous` | ✅ | ✅ | ❌ | ❔ | ❌ | ❔ | – |
| HTTP/2 smuggling and desync | ✅ H2.TE, H2.CL at `dangerous`; pause-based desync | 🟡 BApp | 🟡 H2 cache poisoning | ❌ | ❔ | ❌ | ❔ | – |
| Cache poisoning | ✅ | ✅ | ✅ | 🟡 | ❔ | ❌ | ❔ | – |
| Cache deception | ✅ | ✅ | ✅ | ✅ | ❔ | ❌ | ❔ | – |
| Host header injection | ✅ | 🟡 BApp | ✅ | ❌ | ❔ | ✅ | ❔ | – |
| CORS | ✅ look-alikes, subdomains, `http://`, private network access, origins reflected only to a request with a cookie | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Open redirect | ✅ parameters, the path (`//host`, directory redirects keeping `//host/%2e%2e`), and a redirect back's Referer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| File upload | ✅ served, run, hostile, metadata, image processors reading files, running commands, and fetching URLs, malware scanning | 🟡 informational | ✅ | ❌ | ✅ | ✅ | ❔ | – |
| Open proxy, Host routing SSRF | ✅ | ❔ | ❔ | ❔ | ❔ | ❔ | ❔ | – |
| Headers and cookies | ✅ with those a form's script sets | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – |

## APIs and GraphQL

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| GraphQL attacks | ✅ introspection, suggestions, IDEs, batching, depth, CSRF | 🟡 introspection, suggestions | ✅ also aliases, circular queries | ✅ | 🟡 introspection | ✅ 11 attack types | 🟡 introspection | P3 S: alias and directive overloading |
| Responses against the spec | ✅ undocumented fields named like rights, internal state, secrets | ❔ | ❔ | ❔ | 🟡 data exposure | 🟡 narrow checks | ❔ | – |
| Rate limiting | 🟡 sign-in, reset, and emailed codes | 🟡 BApp | 🟡 GraphQL only | ✅ | ✅ | 🟡 AI pentest | ❔ | P2 S: API rate limits, safely |
| Business logic (dates, constraints) | 🟡 limits only the client has: ranges, dates, choices, hidden prices, read-only fields, and API constraints, each proven by the value stored | ❌ | 🟡 a recorder for flows | ❌ | ✅ | 🟡 | ❔ | P3 L: rules nothing on the page states, and flows (steps skipped or repeated) |

## Exposure and known vulnerabilities

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| Sensitive files and paths | ✅ 96 probes, wordlists, backups, soft-404 aware | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | – |
| Secrets in pages and scripts | ✅ also source maps | 🟡 keys, connection strings | ✅ | 🟡 PII | ✅ | ✅ | ❔ | – |
| Known CVEs | 🟡 ~292 probes, each confirmed safely | 🟡 React2Shell; ~10 more by BApp | ✅ ~15,900 entries, weekly | 🟡 ~10 | 🟡 unpublished | ✅ templates and version matching | 🟡 a few, plus CMS plugins | **P1 L**: the declarative check format, then a curated KEV set |
| Outdated server software | ✅ 14 products by version | ❌ | ✅ | 🟡 banners only | 🟡 | ✅ | 🟡 CMSs only | – |
| Outdated JavaScript libraries | ✅ Retire.js | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |

## TLS, DNS, SSH, and the network

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| TLS | ✅ protocols, ciphers, certificates, 15+ implementation flaws, a grade, client simulation, a remediation plan, five root stores | 🟡 certificate only | ✅ incl. post-quantum | 🟡 weak ciphers, Heartbleed | 🟡 cloud scans only | ✅ ~70 checks | ✅ | – |
| STARTTLS services | ✅ 13 protocols | ❌ | ❔ | ❌ | ❔ | ❔ | ❔ | – |
| DNS and mail | ✅ CAA, DNSSEC, AXFR, takeover, SPF, DKIM, DMARC, MTA-STS | ❌ | ❔ | ❌ | 🟡 SPF, DMARC, S3 takeover | ✅ attack surface module | ❔ | – |
| SSH | ✅ `yawast ssh`: versions, algorithms, keys, sign-in methods | ❌ | ❔ | ❌ | ❔ | 🟡 attack surface: open, passwords, defaults | ❔ | – |
| Port scanning | 🟡 opt-in, 999 ports, services named | ❌ | ❔ | ❌ | ❔ | ✅ | 🟡 to find web services | – |

## Reporting and compliance

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| HTML report | ✅ self-contained, full evidence | ✅ | ✅ | 🟡 print from the web | ✅ | ✅ | ✅ | – |
| PDF report | ✅ the HTML report, printed by headless Chrome | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | – |
| Compliance framing | ✅ PCI DSS, ASVS, NIST 800-53, OWASP Top 10 (2025, 2021), API Top 10, CWE Top 25 | 🟡 OWASP Top 10, PCI DSS | ✅ also HIPAA, ISO 27001, SOX, DISA STIG, LLM Top 10 | ❌ | 🟡 OWASP, PCI DSS | ✅ also SOC 2, ISO 27001, FedRAMP, NIS2, DORA | ✅ also ISO 27001, HIPAA (Enterprise) | P3 S: FedRAMP baselines and the DISA STIG are on the backlog |
| Confirmed findings | ✅ confirmation rounds and controls; evidence for each | 🟡 AI step, off by default | ✅ proof-based: safe exploits | 🟡 evidence; `rescan` | ✅ | ✅ | ✅ validated | – |
| Issue trackers and ASPM | ❌ (SARIF to code scanning) | ✅ | ✅ Jira, ServiceNow, Kondukto | ✅ | ✅ | ✅ | ✅ Jira, ServiceNow, DefectDojo | P2 S: DefectDojo import, Jira by webhook |
| Dashboards and trends | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | – (the pipeline's, and the ASPM's) |

## Beyond the scanner

What the commercial vendors are building around their scanners in 2026.
Most of it is outside what yawast is for, but users will ask.

| Capability | yawast | Burp DAST | Invicti | StackHawk | Bright | Escape | Snyk A&W | Next |
|---|---|---|---|---|---|---|---|---|
| LLM and chatbot testing (prompt injection, leakage) | ❌ | ❔ | ✅ | ✅ | ✅ | ✅ | ❔ | **P2 M**: prompt injection and system prompt leakage in chat endpoints |
| Scanning MCP servers | ✅ every revision and transport; authentication, sessions, Origin, routing headers, OAuth metadata, tool poisoning, escapes, rug pulls; tools fuzzed by what they may do | ✅ as an API: its scanner's checks | 🟡 unauthenticated servers | ✅ fuzzes tools; destructive ones excluded by hand | ✅ session IDs, ANSI output | ✅ unauthenticated servers | ❌ | – (`test/labs/mcp`) |
| AI pentesting agents | ❌ (`yawast mcp` serves agents instead) | 🟡 AI-assisted confirmation | ✅ Octo, credits | ❌ | ✅ Agentic Exploiter | ✅ Cascade | 🟡 separate product | – |
| IAST or runtime sensors | ❌ | ❌ | ✅ Shark | ❌ | ❌ | ❌ | ❌ | – |
| Attack surface discovery | 🟡 subdomains, CT logs | ❌ | ✅ | 🟡 from repositories | 🟡 cloud storage | ✅ | ✅ | – |
| Fixes written by AI | ❌ | ❌ | ❔ | 🟡 agent skills | ✅ STAR commits fixes | ✅ "Fix in" coding agents | 🟡 Snyk Code | – |

## Where yawast goes beyond

- **It's a program, not a service.** No account, no API key, no upload of a
  pre-release application's traffic to a vendor, no per-target or
  per-developer price. Every commercial tool here needs its vendor's
  platform; four of the six run the scan in their own cloud (Invicti's
  can also run on-prem).
- **Accounts, end to end.** Registering its own accounts through your inbox,
  or having an administrator's account invite them,
  and testing lockout, reset, two-factor, email changes, deletion, and an
  administrator's actions against them. No commercial scanner tests these;
  Escape and Bright test a few, in their AI pentest products.
- **Sessions as findings.** Fixation, sign-out, idle timeout, predictable
  tokens, tokens left in storage, and sockets that outlive the session.
- **Pipeline ergonomics.** Baselines and expiring ignore rules kept in the
  repository, SARIF with a rule page per finding, JUnit, Markdown, and a
  published report schema. No commercial tool has the set: Burp has JUnit
  but no SARIF, StackHawk SARIF but no JUnit, and none has baselines that
  gate the build.
- **TLS, DNS, mail, and SSH.** A full TLS assessment with a remediation plan,
  the domain's DNS and mail posture, and SSH, in the same tool. Only Escape
  comes near, in its attack surface module.
- **Classes nobody else tests.** ReDoS, CSV formula injection, format
  strings, type confusion, server-side JSON injection, WebSocket
  authentication, data sent to analytics and session replay vendors, and
  password rules against NIST SP 800-63B-4.
- **Access control without a schema.** yawast compares accounts on the pages
  the crawl reached, not only on documented API operations; Invicti, Snyk,
  and StackHawk need an OpenAPI or GraphQL schema to test it.
- **JSON-RPC.** Beyond StackHawk's OpenRPC fuzzing (the only vendor that
  documents any): JSON-RPC 1.0 too, the site's own calls captured in the
  browser, products whose open RPC gives control (Ethereum clients' admin
  and debug namespaces and keyed accounts, aria2, Transmission, Kodi,
  Bitcoin Core), a per-method authentication matrix, made-up tokens, error
  data, CORS, batching beside sign-in methods, and methods classified by
  name so destructive ones are never called.
- **gRPC.** Native gRPC and gRPC-Web, with every schema source (reflection
  v1 and v1alpha, `.proto` files, descriptor sets) and none: the app's own
  gRPC-Web calls, captured in the browser, are fuzzed by field number. And
  the findings no commercial tool documents: reflection, cleartext, admin
  services, a per-method authentication matrix (streaming methods too, where
  unary-only interceptors leave gaps), made-up tokens, error details,
  gRPC-Web CORS, transcoding gateways that expose methods as JSON (and
  around authentication), and message-size and decompression limits. StackHawk, the closest, documents reflection and descriptor
  sets but not what it tests; none says how it avoids destructive methods.
- **MCP servers.** Every revision (stateless 2026-07-28, sessions, and
  HTTP+SSE), and the protocol layer the vendors mostly skip: made-up tokens,
  sessions taken as authentication, Origin, `Mcp-Method` and `Mcp-Name`
  headers against the body, session IDs, OAuth metadata (RFC 9728 and 8414),
  tool poisoning and hidden text judged by rules (no LLM service), escape
  sequences in output, and rug pulls. Tools are fuzzed by what they may do
  (read-only at every level, writes at intrusive, destructive never), where
  StackHawk calls every tool not excluded by hand. Of the six, Bright comes
  closest, with three session checks and ANSI output. PortSwigger's free
  MCP extension for Burp Pro (not Burp Suite DAST) still goes further on
  active OAuth tests and comparing users.
- **Safe by default, with the dial explicit.** A safety filter at every level,
  `--level dangerous` for checks that trigger a flaw, and confirmation without
  exploitation; the open-source code shows exactly what each check sends.

## Where yawast is behind

In order, with what to do:

1. **Inputs** (P1 S each): Postman, HAR, and Burp imports. Five of the six
   document HAR import, and five take Postman; it's the cheapest way for a
   team to reuse its end-to-end tests. (gRPC: done, `http.grpc`.)
2. **Known-vulnerability breadth** (P1 L): Invicti lists ~15,900 known
   vulnerabilities and Escape matches versions against a vulnerability
   database. yawast confirms ~221 CVEs safely. The declarative check format,
   then a curated KEV set, as in `comparison.md`.
3. **LLM endpoints** (P2 M): four of the six now test chatbots for prompt
   injection and leakage. (MCP servers: done, `http.mcp`.)
4. **Enterprise integration** (P2 S): request signing (AWS SigV4), and a
   DefectDojo or Jira path for findings. (mTLS client certificates: done,
   `--client-cert`.)
5. **User-written checks** (P2 M): Burp's BChecks, Invicti's JavaScript
   checks, and Escape's rules DSL; the declarative check format covers this.
6. **SAML** (P3 M): done, `auth.saml` (signature exclusion, KeyInfo keys,
   wrapping, comment truncation, replay); left are wrapping a signed
   Response and encrypted assertions.
7. **Smaller** (P3): a PR comment, scans narrowed to a diff,
   GraphQL alias and directive overloading, more compliance schemes.

Left alone: IAST sensors, dashboards, AI-written fixes, and AI pentesting
agents. They belong to platforms; yawast's MCP server lets an agent drive
yawast instead.

## Sources

Read 2026-12-16.

- Burp Suite DAST: [documentation](https://portswigger.net/burp/documentation/dast),
  [Burp Scanner issue list](https://portswigger.net/burp/documentation/scanner/vulnerabilities-list),
  [CI-driven scans](https://portswigger.net/burp/documentation/dast/user-guide/ci-cd/ci-driven-scans/create-config),
  [API authentication](https://portswigger.net/burp/documentation/dast/user-guide/scanning-apis/configuring-api-authentication).
- Invicti: [documentation](https://docs.invicti.com/),
  [vulnerability index](https://www.invicti.com/web-application-vulnerabilities/),
  [licences](https://docs.invicti.com/ip/licenses),
  [pricing](https://www.invicti.com/pricing).
- StackHawk: [documentation](https://docs.stackhawk.com/),
  [vulnerability index](https://docs.stackhawk.com/vulnerabilities/),
  [MCP server testing](https://docs.stackhawk.com/hawkscan/mcp-server-testing/).
- Bright: [documentation](https://docs.brightsec.com/),
  [test buckets](https://docs.brightsec.com/docs/test-buckets),
  [MCP attacks](https://docs.brightsec.com/docs/mcp-attacks),
  [Agentic Exploiter](https://docs.brightsec.com/docs/agentic-exploiter),
  [STAR](https://docs.brightsec.com/docs/star-capabilities).
- Escape: [documentation](https://escape.tech/docs/),
  [vulnerabilities](https://escape.tech/docs/reference/vulnerabilities/),
  [multi-user testing](https://escape.tech/docs/dast/multi-user-testing/),
  [LLM security](https://escape.tech/docs/dast/llm-security/),
  [incremental scanning](https://escape.tech/docs/automate/ci-cd/incremental-scanning/).
- Snyk API & Web: [documentation](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-api-web),
  [launch announcement](https://snyk.io/news/snyk-launches-snyk-api-and-web-to-reimagine-dast-innovation-for-ai-era).
