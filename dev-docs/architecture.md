# Architecture

yawast is a web application security scanner designed first for automation:
CI pipelines and AI agents need targeted checks, structured output, stable
identifiers, and predictable exit codes. A human-friendly text report is one
output format among several, not the core of the design.

## Goals

- **Targeted.** Run one check, a family of checks, or everything, selected by
  ID pattern, tag, and maximum intrusiveness.
- **Machine-first output.** Stable rule IDs, finding fingerprints, versioned
  JSON schema, SARIF, and streaming JSONL.
- **Safe by default, active when asked.** Active injection testing is a core
  capability, gated by an explicit intrusiveness level.
- **Easy to maintain.** A single static Go binary; minimal dependencies; no
  global state; every check testable in isolation.
- **Verified against realistic targets.** Integration tests run against
  [xenon](https://github.com/adcaudill/xenon), which simulates real
  vulnerabilities without being exploitable.

## Layout

```
cmd/yawast/              entry point
pkg/finding/             public schema: Finding, Rule, Report, Event (stable API)
internal/engine/         check interface, registry, selection, knowledge base, scheduler
internal/engine/enginetest/  helpers for running checks in unit tests
internal/facts/          knowledge-base keys shared between checks
internal/httpx/          instrumented HTTP client and evidence capture
internal/inject/         injection point model and request mutation
internal/stack/          technology stack profile, and what it rules out
internal/htmlx/          link and form extraction
internal/rules/          embedded rule catalog (catalog/*.yaml)
internal/output/         text, json, jsonl, sarif writers
internal/scan/           scan requests and options, shared by the CLI and the MCP server
internal/mcpserver/      MCP server (yawast mcp)
internal/cli/            command-line interface
checks/                  built-in checks, one package per family
checks/all/              imports every check package (registration)
test/integration/        full scans against xenon (in-process, HTTP and HTTPS)
```

## Core concepts

### Rules and findings

A **rule** is a catalog entry for a class of issue: stable ID, name, default
severity, description, remediation, CWE, references. Rules live in YAML under
`internal/rules/catalog/` and are embedded in the binary. Rule IDs are
lowercase and dotted (`http.cookies.secure.missing`, `inject.sqli`), and **must never change once
released**: CI baselines, suppressions, and SARIF history depend on them.

A **finding** is one observed instance of a rule. The engine fills in severity
and title from the catalog, de-duplicates by fingerprint, and attaches the
check ID. The **fingerprint** hashes the rule ID, normalized URL (no query
string), method, parameter, and an optional check-supplied `Key` (e.g. the
cookie name). It deliberately excludes evidence and payloads so it is stable
across runs.

### Checks

```go
type Check interface {
    Meta() engine.Meta
    Run(ctx context.Context, env *engine.Env) error
}
```

`Meta` declares the check's ID, phase, intrusiveness, tags, and the rules it
may emit. Intrusiveness is the worst case a check may cause: `passive`, `safe`,
`intrusive`, or `dangerous`. A check is `dangerous` only when confirming a
vulnerability means triggering it, with side effects beyond the request (a
crashed worker, an unstable service). Its payloads must still be harmless: no
lasting change, nothing that weakens the target's security (a file with a
random number, not a shell). Say what can happen in its description and its
rule page, and measure it against real software in `test/labs/` first. CVE
checks report only what they can show is exploitable, so a backported fix is
never reported. Checks register themselves from `init()` and are linked in via
`checks/all`. A check:

- never prints; it reports only through `env.Emit`;
- honors `ctx` cancellation;
- returns an error to mark itself failed without aborting the scan (unless
  marked `Required`, such as `recon.root`: if the target cannot be reached the
  scan stops and exits non-zero);
- may only emit rules it declares. Emitting anything else fails the check, and
  `checks/all` has a test that every declared rule exists and every rule is
  reachable.

Panics are recovered and recorded as check failures.

### Phases and the knowledge base

Checks run in phases. All checks in a phase finish before the next starts;
within one, up to `--concurrency` (4) are at work at once, each started as
soon as those it's `After` are done (`internal/engine/queue.go`).

| Phase       | Purpose                                         | Examples                     |
|-------------|-------------------------------------------------|------------------------------|
| `recon`     | Fetch the target, establish baselines           | `recon.root`, `discovery.sitemap` (robots.txt and sitemaps), `discovery.ds-store`, `discovery.wordlist.*` (opt-in); these seed the crawl |
| `discovery` | Find content and injection points               | `discovery.crawl` (breadth-first, 8 fetches at a time, `--max-pages`, default 1000), `discovery.files`, `http.methods` |
| `analysis`  | Evaluate collected responses (no new probes)    | `http.headers`, `http.cookies`, `http.response`, `http.content` |
| `active`    | Send payloads and probes                        | `inject.sqli`, `inject.xss`, `inject.cmdi`, `auth.user-enum`, `http.cors`, `apps.*` (only on sites showing the product) |
| `final`     | Analyze everything gathered, including responses to probes (no new requests) | `http.errors`, `discovery.wordlist.results` |

Checks share results through the per-scan **knowledge base** using typed keys
declared in `internal/facts` (`facts.Root`, `facts.Pages`, `facts.Points`).
A key is a contract between the producer and consumers.

Every request, from whichever check, goes through one HTTP client, so its
rate limit and its slowing down for a target that refuses requests hold for
the scan as a whole. What keeps it busy:

- **Waits give the check's place up.** Whatever waits for something other
  than the target (an email, a one-time code, a timer) does it through
  `internal/idle` (`idle.Sleep`, `idle.Wait`), never a bare `time.After`:
  another check then starts in its place. The waiting one goes on at once
  when its wait is over, over the limit if need be, since a one-time code
  doesn't keep.
- **Checks on accounts of their own run beside the phases.** A final check
  that implements `engine.Apart`, and says yes, starts once `analysis` is
  done (`auth.totp`, `auth.password-reset`, `auth.account-lifecycle`,
  `auth.idle-timeout`). It must touch neither the scan's session nor an
  account another check signs in to, unless it's `After` that check. The
  `load` phase waits for them: its probes are timed. What may get the scan's
  address refused (wrong codes by the dozen) goes after `env.AwaitLast`.
- **Writes come after reads, one check at a time.** Within a phase, every
  check sends what only reads first, side by side; those with something to
  write then do, each with the site to itself (`internal/engine/gate.go`).
  Otherwise one check's stored records show in the pages another is
  comparing, and two that post at once can have the site undo one's
  request. `facts.EachPoint` does this for the points it yields, and puts an edit
  form's record back after each point's tests (`httpx.DeferRestore`). A check
  that writes some other way sets `Meta.Writes`, or, when it waits for
  something afterwards (an email), puts its sending between
  `env.BeginWrites` and the function that returns. A check waiting to write
  gives its place up, so all of the phase's checks get to their reads. One
  that waits for something else isn't waited for. The turns are the same in
  each scan: checks with `Meta.Writes` first, since payloads left in a
  record they read and put back would mislead them, then the others by ID.
- **Where stored values show is found once.** `storing.MapOf` plants a
  plain marker through each input that can store something, looks for them
  as each of the scan's accounts and in the pages its scripts draw, and
  puts edited records back. The first check that asks has it made; the
  others share it (`Places`, `PagesFor`), and send only their own values.
  It writes, so call it only from a check that does; `KnownMap` never
  makes it. The other accounts are signed in and crawled once too
  (`storing.Viewers`). A check that leaves values behind adds a
  `storing.Watch`, and `inject.stored-later` shows it every page once more
  at the end of the scan.
- **The site changes meanwhile.** A check running beside others can't take
  a page's change for its own doing: compare with a page fetched now
  (`oracle.sameNow` in `checks/auth`), or repeat in random order.
  Races need a quiet server, one that isn't working through the attack
  checks' requests: after `env.AwaitLast`.
- **A check left alone tests several inputs at once.** `facts.TestPoints`
  calls a check's test for each point as `EachPoint` yields them, and uses
  places no check is waiting for (`env.Spare`) for more of those that only
  read. The function is called from several goroutines: guard what it keeps
  between points, and don't let the report depend on which point came
  first. Points that write are still tested one by one.
- **What times the target has it quiet.** `inject.ConfirmDelay` and
  `ConfirmWork` run one at a time, and hold the requests of the tests
  beside them (`httpx.Quiet`). Measuring something first, to size what's
  sent, belongs inside `inject.Quietly` too: Oracle's delays are work, and
  a calibration slowed by other tests made them too short to tell. Send
  with the context these give, or the request waits for itself.
- **Tests that only read get a session each.** PHP and others hold a
  session's lock while they answer. Both loops send a point's requests
  through `httpx.Client.Lane`: the scan's session when it's free, or another
  of the same account, opened when first needed, with a guard of its own
  that signs it in again. Use the context the loop gives, not the check's.
  A lane that can't be kept falls back to the scan's session, and one that
  ends the scan's session is the last opened. It takes a page that shows
  whether a session works (`SessionGuard.CheckURL`), a sign-in form, and no
  second factor.
- **Parts of a check** that don't share an account or a tab run with
  `env.Together`.

With `--concurrency 1`, none of this overlaps. The report's
`stats.idle_seconds` and `idle_for` say how long no check was at work, and
what the scan was waiting for.

### Intrusiveness

| Level       | Meaning                                                              |
|-------------|----------------------------------------------------------------------|
| `passive`   | Only requests a normal browser visit would make.                     |
| `safe`      | Unusual but harmless requests that should not change state: file probes, error-inducing input to idempotent (GET) endpoints. **Default.** |
| `intrusive` | May change state or create load: injecting into POST forms, time-based payloads, brute force. |

The level applies at two granularities: a whole check (its declared
`Intrusiveness`; checks above the cap are skipped and listed in the report),
and individual probes within a check (`env.Allows(level)`). Injection checks
call `env.AllowsPoint(p)`, which requires `intrusive` for non-idempotent
points. So `inject.sqli` is a `safe` check that tests GET parameters by
default, and adds POST forms and time-based payloads at `--level intrusive`.

Independently of the level, the safety filter (`inject.Hazard`,
`internal/inject/safety.go`) keeps the scan away from requests that look
destructive: DELETE (and its overrides), and requests whose path, parameter
names, action parameters, submit buttons, link text, or API operation name
say they delete data, sign out, change credentials, spend money, send
messages, or administer the server. Producers of points add them with
`facts.AddPoints` (or the crawler's point set), which leaves such points out
and notes them; the crawler doesn't follow such links. A check that sends
requests of its own from collected forms or captured requests (as
`http.csrf.validation` does) asks `inject.FormHazard` or
`inject.RequestHazard`, and records what it skipped with `facts.Held`.
`--destructive` (`Settings.Destructive`) lifts the filter except for
sign-outs. New word lists belong in `safety.go`, with a case in
`safety_test.go`.

### Opt-in checks

Intrusiveness is about what requests do to the target, not how many there
are. Checks whose request count scales with the site (for example,
`discovery.backups`, about 15 requests per crawled page) set `Meta.OptIn`:
they run only when enabled with `--enable <pattern>` (or named by exact ID in
`--checks`), still subject to `--level`. Opt-in checks that did not run are
listed in the report as skipped, with the reason "off by default".

### Stack-aware selection

`internal/stack` builds a profile of the target's stack from what the scan
has collected (pages, error pages, and server errors probes triggered):
values in six dimensions (edge, server, os, language, framework, database),
each with a confidence (tentative, firm, certain) and evidence. `stack.Of(env)`
returns it, rebuilt when more has been collected; `--assume` adds values,
and `--stack off` disables exclusion. `recon.stack` records it as the
`stack` observation.

Payload selection within the injection checks has three more shared parts:

- `discovery.api-values` replaces the made-up values of an OpenAPI
  document's operations with ones the API accepts (`facts.LivePoints`, which
  `facts.InjectionPoints` applies). It moves a request that changes a record
  only to one the scan made; without one, the document's sample stays.
- `facts.Survival` probes once per point which special characters the input
  removes; `RemovesAny` says whether a payload can arrive.
- `facts.Refused` says whether an address refuses every value of a point. A
  check with many payloads asks through `facts.Shorten`, sends a short set
  there (never none: such an address can still be injectable), and calls
  `Note` so the report names it. Never use it for headers, cookies, or paths.

`Profile.Excludes(dim, names...)` is the only way checks rule anything out,
and it is conservative: any evidence of one of the names keeps them in; OS
and server are exclusive per origin, so another value known with certainty
excludes the rest; languages and frameworks are excluded only when another
is certain and nothing shows the excluded one; databases are never excluded.
An edge (CDN, proxy) lowers what its `Server` header says about the origin to
firm, which excludes nothing.

It is used in two ways. Item filtering: checks drop guesses that cannot
apply (wordlist names by extension, `files.yaml` entries by their `tech:`
field, shell payloads by OS) and note what they skipped. Check gating: a check
lists `Meta.Requires` (for example `stack.Needs(stack.Language, "java")`); the
engine skips it before it runs when a requirement is ruled out, with the
result "not applicable: ..." in the report, unless it was named exactly in
`--checks` or `--enable`. Only guesses are filtered: what the crawl
discovered is always tested. Ordering without exclusion (SQL injection's time
payloads, identified database first) uses the profile too.

## Active injection

Injection is designed as a pipeline so that every technique benefits from
every improvement to discovery:

```
discovery checks ──► inject.Point (KB) ──► active checks ──► findings
 (crawl, forms,        (method, URL,        (sqli, xss, cmdi,
  rendered pages,       location, name,      redirect, ssti,
  their API requests,   original value)      path traversal, crlf,
  API descriptions)                          xxe)
```

**Injection points** (`internal/inject`) describe one parameter in one request
shape: `query`, `body-form`, `body-json` (a field of a JSON body, named by its
path, such as `filter.limit`), `path` (a segment of the URL path, by index;
points that differ only in that segment are one), `body-multipart` (a field
of a multipart/form-data body, sent with a small file for each file input),
`body-xml` (an element's text, by byte span, so the rest of the document is
sent byte for byte), `header`, and `cookie`. `discovery.path-params` makes the
identifiers in crawled paths (numbers, UUIDs, long hex strings) `path`
points, and `discovery.openapi` does the same for path parameters. A point can carry request headers to send
with every payload (an API's `Authorization` or `X-` headers, captured from
the browser), and the original JSON body. `Point.Build(ctx, payload, mode)`
produces the mutated request (replace or append), and `Point.Baseline`
produces the unmodified one. Active checks never construct requests by
hand, so a new point location extends every injection check: JSON body
points came from `discovery.render`'s captured API requests
(`inject.FromRequest`) with no change to the SQLi, XSS, or command
injection checks.

API descriptions feed the same pipeline (`internal/apidesc`, analysis
phase). `discovery.openapi` parses OpenAPI 3 and Swagger 2.0 documents
(JSON or YAML) among the collected responses, such as the one
`discovery.files` finds at `/openapi.json`: it resolves local `$ref`s, the
first server URL (or Swagger's host and basePath), and builds each GET and
POST operation's request from the document's examples, defaults, and enums
(or values made up by type), on the target's host only. PUT, PATCH, and
DELETE are left out, as they change data. `http.graphql` asks an endpoint
that answers introspection for its schema and builds one query per query
field with a String or ID argument, the argument sent as a variable, so
each is a `body-json` point named `field.argument`. Mutations are left out.
GraphQL queries are POST requests without side effects, so their points are
marked `ReadOnly` and tested at the safe level, like GET parameters. Both
build requests and hand them to `inject.FromRequest`.

### Detection techniques

Shared building blocks live in `internal/inject`:

- **`Comparer`** decides whether two responses are "the same page". It is
  built from two baseline responses: segments (lines and tag boundaries) that
  differ between them are paired, and the fixed text around each changing
  token becomes a template, so later timestamps, nonces, and CSRF tokens in
  the same slot are ignored. Injected values (raw, HTML-, and URL-encoded) are
  stripped before comparing.
- **`ConfirmDelay`** decides whether response time follows a requested delay.
  A single probe of *d* seconds must take at least ~*d*; only then is a
  zero-delay control, a *2d* probe, and a second control sent. Each probe
  must exceed the preceding control by most of its delay and controls must
  be fast, so slow targets, single stalls, and WAF tarpits (which delay any
  suspicious request by a fixed amount) do not confirm. Timings use the HTTP
  client's request duration, which excludes rate-limiter waits. The delay is
  `--time-delay` (default 3s).
- **Random markers** (`Token`, `Letters`, `Number`) so every probe is unique
  and cannot match stale or unrelated content.

The checks built on them:

| Check | Techniques | Confirmation |
|-------|-----------|--------------|
| `inject.sqli` | error-based → boolean-based → time-based (intrusive) | Error: DB error absent from baseline; *certain* if the balanced form (`''`) is clean. Boolean: true condition matches the baseline and false differs, in two rounds with different numbers, and both false responses agree. Time: `ConfirmDelay`; skipped when the baseline is already slow. Only `AND` payloads are used: `OR` can turn a targeted `UPDATE`/`DELETE` into one affecting every row. |
| `inject.xss` | context-aware reflection | A marker locates each reflection; a tokenizer classifies its context (HTML text, quoted/unquoted attribute, URL attribute, event handler, script/style/textarea/title, comment). A context-specific payload is sent and the response is *parsed*: the injected element or attribute must exist (*certain*). JavaScript string breakouts and `javascript:` URLs are confirmed textually (*firm*). |
| `inject.redirect` | marker host in redirect-like parameters | The `Location` header (resolved as a browser does, so `//host` and `/\host` count), a meta refresh, or a script assigning the location must point at the marker host (`.invalid`, never contacted). Bypass forms: protocol-relative, backslash, and origin-prefix (`https://site@host`). |
| `inject.dom.static` | taint analysis of page JavaScript (`internal/domtaint`) | URL sources to HTML, script, and navigation sinks through scope-resolved variables; *tentative*. Inline scripts and same-origin files, skipping known libraries. |
| `inject.dom.browser` (opt-in) | headless Chrome (chromedp) | Sinks are hooked before page scripts run; payloads in the fragment and query. *Certain* when the payload calls back (executes) or the page navigates to the marker host; *firm* when markup reaches an HTML sink intact but does not run (CSP). Page loads count against `--rate`. |
| `inject.cmdi` | output-based → time-based (intrusive) | `echo` of a marker split by shell quoting (`yw12''ab34`; `yw12^ab34` for Windows `cmd`): only a shell joins the pieces, so plain reflection of the payload never matches. Confirmed with a fresh marker. Blind: `sleep`/`ping -n` with `ConfirmDelay`. |
| `auth.user-enum` | response, then timing (intrusive) | Login and reset forms. Candidates (`--username` first, then common names) vs. random controls: a candidate's page must differ consistently while fresh controls agree. Timing: interleaved samples; every candidate sample slower than every control sample, by more than twice the control spread. |
| `discovery.files` | known paths (`checks/discovery/files.yaml`) | Content match per path; HTML responses rejected for non-HTML files; random-path soft-404 responses that match the same pattern disqualify the probe. Found files are added to `facts.Pages` for analysis checks. |

Each finding records its technique and supporting data (DBMS, context,
timings, username) in `evidence.data`, the exact payload, and a highlight.

Planned: out-of-band (DNS/HTTP callback) detection, path traversal, SSTI,
stored XSS, and path injection points.

## HTTP client

`internal/httpx.Client` is created once per scan and passed to checks via
`env.HTTP`. It applies rate limiting, proxying (e.g. Burp), extra headers and
cookies (auth), a bounded body size, and request counting, and it buffers
request bodies so every exchange can become evidence. It also keeps the
first 200 server errors (5xx) from every check, so `final`-phase checks can
analyze errors triggered by active probes. There is no cookie jar:
requests are independent so checks cannot interfere with each other through
server-set state. Authenticated scanning will be handled explicitly (session
setup in `recon`, injected via options), not by shared mutable state.

Every request a scan makes goes through this client, so a logging proxy
such as Burp captures all of it. Requests `net/http` cannot express (no
Host header, malformed framing, smuggling probes) are written by hand with
`Client.SendRaw`, or `Client.Dial` for full control of the connection.
Both open the connection through the configured proxy: an HTTP(S) proxy
gets a CONNECT tunnel, for plain-HTTP targets too, because a proxy
forwarding the request itself would rewrite it; a SOCKS5 proxy gets a
SOCKS connection. The bytes then reach the target exactly as written, and
an intercepting proxy still logs them. A `forbidigo` lint rule rejects
`net.Dial`, `tls.Client`, `http.Get`, `http.Client` and similar in
`checks/`, so a check cannot bypass the proxy by accident.

There are two exceptions. First, DNS checks: `internal/dnsx` queries
resolvers (the system's, or `--dns-server`), which an HTTP proxy cannot
carry. They query resolvers, never the target, and skip targets given as
IP addresses. Second, TLS checks: an intercepting proxy
terminates TLS, so through one they would measure the proxy's TLS instead
of the target's. Both connect directly and note this in the report when
`--proxy` is set.

## Output

Writers implement `OnEvent` (streaming) and `Finish` (final report):

- `text`: human-readable summary.
- `json`: the full `finding.Report`, versioned by `schema_version`.
- `jsonl`: one event per line (`scan.start`, `check.start`, `finding`,
  `check.done`, `scan.done`), for long scans and agents acting on partial results.
- `sarif`: SARIF 2.1.0 for GitHub code scanning and similar tools.

Reports embed the catalog entries for every rule they reference, so they are
self-describing.

Reports separate **findings** (problems, which have rules, severities, and
fingerprints, and drive `--fail-on` and SARIF) from **observations**: facts
about the target that are not problems, such as the technologies it runs
(with version status), the HTTP methods it allows, its HSTS policy,
third-party scripts, and what the crawl covered. `finding.ObservationKinds`
lists the kinds. A check declares the kinds it records in `Meta.Observes`
(as it declares rules) and calls `env.Observe`. Observations appear in the
JSON report (`observations`), as `observation` JSONL events, and as a text
summary. They were added in schema 1.3.0. Something that is only context
(a WAF, a sitemap) is an observation, not an `info` finding.

A finding should be reported once, under its most specific rule. Checks
that summarize what others found ask `env.Reported(url)` whether another
check already reported a location: `discovery.wordlist.results` skips a
wordlist hit on `/.git/config`, for example, because `discovery.files`
reported it as an exposed Git repository.

A clean report must not be mistaken for full coverage. Checks record limits
they hit (the crawl's page budget, the backup check's candidate cap) with
`env.Note`; notes appear in each check's result (`checks[].notes`), in the
text summary, and as SARIF tool notifications. A scan that stopped early
(interrupted, `--max-time`, or a required check failed) sets
`report.incomplete` with the reason, and SARIF marks the invocation
unsuccessful. Both were added in schema 1.2.0.

A report can combine scans of several targets (`yawast mail`: the domain,
then each MX host). Each check result then names its target
(`checks[].target`, such as `mx1.example.com:25`; empty for the main target),
and the text output shows it (`note (tls.config @ mx1.example.com:25)`).
Findings already name their host in `location.url` (`smtp://host:25`). Added in
schema 1.4.0 (1.5.0 adds `stats.out_of_scope_requests`).

Exit codes are part of the CI contract: `0` success, `1` findings at or above
`--fail-on`, `2` usage or runtime error (including an unreachable target).

## Testing

- **Unit tests** per check use `httptest` servers and
  `enginetest.Run`, which runs checks through the real engine.
- **Registry consistency** (`checks/all`) verifies the check/rule contract.
- **Integration tests** (`test/integration`) run a full intrusive scan
  against xenon over HTTP and HTTPS and compare the result with
  `testdata/xenon.yaml`:
  - `expected`: findings that must be reported (catches detection regressions);
  - `allowed`: correct findings outside xenon's scenarios;
  - `pending`: xenon scenarios not yet detected (the detection backlog).

  Any finding matching neither `expected` nor `allowed` fails the test, so
  false positives are caught as well as missed detections, including anything
  reported on xenon's `/safe/` twins. A coverage test requires every vulnerable
  scenario from `xenon.Scenarios()` to be listed as expected or pending, so a
  xenon upgrade that adds scenarios forces them to be triaged.

### Xenon

xenon is the realistic target: it behaves like real vulnerable software (real
error messages, real header formats, plausible timing) while never being
exploitable. It is a Go `http.Handler`, so the integration suite runs it
in-process with `httptest`; no Docker or network setup is needed, and it runs
as part of `go test ./...`. Most vulnerable scenarios have a safe twin under
`/safe/`, so false positives are tested too.

When adding a detection, add (or extend) the matching xenon scenario first,
then move it from `pending` to `expected`. To scan an external instance, use
`make xenon` and `make integration-external`.

### Headless browser

`internal/browser` runs one headless Chrome or Chromium per scan
(`engine.Settings.Browsers`), started on first use and shared through tabs.
It uses the scan's proxy, User-Agent, headers, and cookie, and each page
load goes through the HTTP client's rate limiter and request count
(`httpx.Client.Account`). Checks get it with `env.Browser()`, which starts a
private one when the scan has none (tests). A tab tracks network activity to
know when a page has settled, limited to the target's site, so third-party
telemetry does not keep it waiting. It also records the page's XHR and fetch
requests.

Three checks use it. `auth.login` (recon phase) signs in with the configured
account and hands the session to the HTTP client (`Client.SetSession`:
cookies merged into every request, headers such as a bearer token, and
secrets redacted from evidence); the browser's tabs share it.
`discovery.render` (analysis phase) renders application shells the HTML
crawl found (`htmlx.ClientRendered`) and adds their rendered links, forms,
and parameters, and the injection points of the API requests they make, to
the knowledge base before the active checks run (`--render
auto|always|never`). It also submits credential screens that have no HTML
form once (`Tab.FindLogin`, `Tab.SubmitLogin`, which type and click with
real input events) and records the request carrying the username
(`facts.CapturedLogins`), which user enumeration replays over HTTP.
`discovery.script-api` (analysis phase, after the render) reads the
scripts the pages load, and the chunks they load later (a webpack chunk
map, an ES build's imports), for the API calls their code builds
(`internal/jsapi`: string building evaluated through route helpers,
`this.` fields by class, the values subclasses pass their parents, and
minified router helpers learned from their definitions), fetches the GETs
the scan doesn't have, and adds those that answer as pages.
`discovery.scripted-forms` (analysis phase, after the render, intrusive)
presses the buttons of forms a script sends, with everything held in the
browser, and records what the script filled in: headers
(`inject.ScriptHeaders`), cookies, and values used as a parameter's name
(`inject.LocQueryName`, `inject.LocFormName`).
`discovery.form-limits` (analysis phase, after the render, intrusive) tries
values in the site's forms (`browser.FormTester`: every request but GETs
held and answered 204, which leaves the page in place for the next try).
It records values the page takes, which `facts.InjectionPoints` puts in the
form's points when the usual ones are refused, and the limits only the
script has (`facts.ClientForms`). What a field takes by its HTML, or an
API's description, is an `internal/fieldrule` rule, on `htmlx.Field` and
`inject.Point`: it yields a value that fits, and values just past each
limit. `logic.client-limits` sends those to the server first thing in the
active phase, and reports the ones the site shows again afterwards.
`inject.dom.browser` (opt-in) observes DOM sinks. When no browser is
installed, checks note what went untested instead of failing.

### TLS

The TLS checks are specified in [parity.md](parity.md#tls) and implemented
natively (no SSL Labs). `internal/tlsprobe` builds its own ClientHellos for
enumeration (Go's `crypto/tls` deliberately cannot offer legacy protocols
and suites), and completes TLS 1.0 to 1.3 handshakes itself where a probe
needs to (renegotiation, resumption, early data, ROBOT, CBC padding). Full
handshakes for the certificate checks use `crypto/tls`, and validation uses
`crypto/x509` against an embedded Mozilla root store. There is one check per
concern: `tls.certificate`, `tls.revocation`, `tls.config`, `tls.features`,
`tls.dane`, and one per vulnerability probe. They run in `yawast scan` on
HTTPS targets, and in `yawast tls host:port` on any TLS service, where
`internal/starttls` performs the protocol's upgrade (SMTP, IMAP, POP3, FTP,
LDAP, XMPP, PostgreSQL) before every connection. `mail.transport` checks the
mail domain's MTA-STS, DANE, and TLS-RPT.

## Scan requests and options

`internal/scan` turns a request into an engine run, for every front end: the
`scan`, `tls`, and `dns` commands and the MCP server. A request is a mode
(`web`, `tls`, or `dns`, which decides how the target is read and which checks
can run), a target, a check selection (`checks`, `tags`, `exclude`, `enable`,
`level`), and option values. `Prepare` validates it, selects checks, loads data,
builds the HTTP client, and (for websites) follows the target's redirects.
`Plan.Run` runs it.

Every scan setting is one entry in `scan.Options`, with its name, type,
default, help, allowed values, the modes it applies to, and who may set it:

- `Agent`: per scan, from the command line or an MCP client;
- `Operator`: only on the command line, including `yawast mcp`'s, where it applies
  to every scan the server runs. This covers options that read local files or
  URLs, choose executables, set the proxy, or set the request rate;
- `CLIOnly`: not offered over MCP at all (signing in).

From this table, `AddFlags` registers the command-line flags, `FromFlags` and
`FromJSON` read values (validating types and allowed values), and the MCP scan
tool's JSON Schema is generated.

Modes are defined in `internal/scan` too: `scan.Modes` lists them, and
`modeChecks` gives each one's check filter. `yawast scan` runs all checks except
those that test mail servers (tag `smtp`) and mail client endpoints
(`mail-client`). `yawast tls` runs TLS and mail checks without HTTP ones.
`yawast dns` runs the `dns`-tagged checks. `yawast mail` runs the mail checks for
the domain, plus DNSSEC. In `dns` and `mail` modes, the domain given is the mail
domain (`Settings.MailDomain`), not its registrable domain. The MCP server reads
the mode list and filters (`scan.Runs`), so a new mode needs no change there.

**Adding a scan setting** takes one entry in `scan.Options` and one line in
`settingsFrom` that copies the value into `engine.Settings` (or the HTTP
options). The flag, its validation, the MCP schema, and `list_options` follow
from the entry. Adding a check, rule, or observation kind needs no change in
either front end: they reach users through the registry, the catalog, and the
report schema.

### Targeted requests

A scan can test one request without a crawl. The target URL's query
parameters, and a body given with `--data` (`--method`, `--content-type`),
become injection points through `discovery.target`. `Prepare` adds that check
whenever an injection check is selected. Its points are tested first, with
the values given. `--param` restricts every injection check to the named
parameters (`facts.InjectionPoints` applies the filter, and dedupes points by
`Point.Key`). Body fields are non-idempotent, so they are tested at
`--level intrusive` unless `--method` says otherwise.
`yawast scan 'https://x/item.php?id=1' --checks inject.sqli --param id` sends
only what the SQL injection check needs, about 4 requests against xenon.

## Mail scans

`yawast mail <domain>` is the only mode that scans several targets. `Prepare`
splits the selected checks in two:

- **Domain checks** (`MailDomainCheck`): the DNS-only mail checks and DNSSEC.
  They run first, against the domain.
- **MX checks** (`MXCheck`): the `smtp`-tagged checks and the TLS checks. They run
  against each MX host on port 25, with STARTTLS (`smtp://host:25`), as separate
  engine runs, two at a time, sharing the HTTP client and so the rate limit.

`prepareMX` looks up the MX hosts and decides which to scan:

- at most `--max-mx`, in preference order;
- each set of addresses once (several names for one server are scanned
  once);
- only hosts the policy allows (`--allow-target` in `yawast mcp`);
- for hosts run by a hosted provider (`mailx.Provider`: Google Workspace,
  Microsoft 365, Proofpoint, ...), only the SMTP checks, unless `--mx-tls all`.
  Their TLS is the provider's to configure, and scanning it again for every
  customer domain risks rate limits. A provider's own domain is scanned in
  full.

Before the MX runs, one connection tests port 25. If no MX host answers, which
is common on cloud and residential networks, the report says so instead of
listing a failure per check. Notes about all of this go to the `mail.mx`
result.

Certificate findings on MX hosts depend on the domain's policy. Senders
validate MX certificates only when the MTA-STS policy is in enforce mode;
DANE validates against TLSA records instead, which `tls.dane` checks. So
`runMail` reads the domain run's `mail.mta-sts` observation and sets
`engine.Config.Adjust` for the MX runs. Validation findings (untrusted,
expired, hostname mismatch, ...) keep their severity under an enforcing
policy, and become informational otherwise. Either way they say why in
`severity_context`. Protocol and cipher findings keep their severities.

Mail client endpoints (`mail.clients`, tagged `mail-client`) are part of the
domain run. They are found from SRV records, autoconfiguration, or the usual
names, and are connected to directly. Unlike MX hosts they are not separate
engine runs: one connection per endpoint, inside one check. The allowlist
reaches the check as `Settings.AllowHost`.

The parts' reports are merged: findings by fingerprint, observations by kind,
subject, and value, plus check results, rules, data sources, and request
counts. The events are passed through as they happen, except that the
combined stream has a single `scan.start` and `scan.done`.

## Agents (MCP)

`yawast mcp` serves the scan layer over the Model Context Protocol (stdio,
using the official Go SDK). Its tools are generic: they read the check
registry, the rule catalog, and the option table, and run `scan.Request`s, so
they do not change when features are added:

| Tool | Does |
|---|---|
| `list_checks` | checks, with phase, level, modes, tags, opt-in, requirements, rules, and observation kinds; filter by mode, tag, or text |
| `list_rules`, `explain_rule` | the catalog: severity, description, remediation, CWE, references, and the checks that report each rule |
| `list_options` | the scan options for a mode, whether a scan can set each one, and the server's values |
| `scan` | starts a scan and waits up to `wait_seconds` (default 60, at most 300) for its results, sending progress notifications if the client asked for them |
| `get_scan` | a scan's status, or its results once finished |
| `get_results` | pages through findings and observations, filtered by severity, rule, check, or observation kind |
| `get_finding` | one finding with its HTTP evidence (bodies cut at 8 KiB) and its rule |
| `list_scans`, `cancel_scan` | the server's scans |

Scans run in the background under the server's context, not the tool call's,
so a long scan outlives the call that started it. At most `--max-scans` run at
once, and the 50 most recent finished scans are kept. A finished scan's result
is compact: findings (most severe first, without HTTP evidence, at most 50),
observations (when there are at most 40; otherwise counts by kind), and the
checks that failed, were skipped for a reason other than being opt-in, or
noted limits.

Agents choose what to scan. The person running the server sets the limits:
`--allow-target` (host name patterns and CIDR networks; optional), checked
against the target and again after its redirects, which are not followed
outside the allowlist; `--max-level`; and the `Operator` options. An agent
therefore cannot make yawast read local files, run an executable, use another
proxy, or raise the request rate. Signing in is not offered: credentials
would pass through the agent, and could be sent to any target it chose. Note
that checks following a target's own records (MX hosts for DANE, the MTA-STS
policy host) connect to the hosts those records name.

## Roadmap

See [parity.md](parity.md) for a check-by-check comparison with yawast-ng, and
[comparison.md](comparison.md) for how yawast compares with ZAP, Burp Scanner,
Nuclei, Wapiti, and Nikto, and what to build next; [commercial.md](commercial.md)
does the same for commercial DAST products used in CI.
Not yet built, roughly in order:

- **Declarative checks:** generalize `files.yaml` into request/match
  definitions for simple checks (version disclosure, misconfigurations), so
  contributors can add them without Go.
- **More injection:** path traversal, SSTI, out-of-band
  detection; path and multipart injection points.
- **CI features:** config file (`yawast.yml`), baselines and suppressions by
  fingerprint, GitHub Action, release builds and container image.
- **More data-driven checks:** further fingerprint datasets, following the
  pattern used for software versions, error messages, and Retire.js: embedded
  snapshot, scheduled refresh PR, a `--versions`-style override, and checks
  recording the data they use with `env.UseData`, so it appears in
  `report.data_sources`.
