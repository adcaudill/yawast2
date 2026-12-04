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
internal/htmlx/          link and form extraction
internal/rules/          embedded rule catalog (catalog/*.yaml)
internal/output/         text, json, jsonl, sarif writers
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
lowercase and dotted (`inject.sqli.error-based`), and **must never change once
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
may emit. Checks register themselves from `init()` and are linked in via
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

Checks run in four phases. All checks in a phase finish before the next
starts; within a phase checks run concurrently.

| Phase       | Purpose                                         | Examples                     |
|-------------|-------------------------------------------------|------------------------------|
| `recon`     | Fetch the target, establish baselines           | `recon.root`                 |
| `discovery` | Find content and injection points               | `discovery.crawl`            |
| `analysis`  | Evaluate collected responses (no new probes)    | `http.headers`, `http.cookies` |
| `active`    | Send payloads to injection points               | `inject.sqli.error`          |

Checks share results through the per-scan **knowledge base** using typed keys
declared in `internal/facts` (`facts.Root`, `facts.Pages`, `facts.Points`).
A key is a contract between the producer and consumers. If phase ordering
proves too coarse, checks can later declare `Needs`/`Provides` keys and the
scheduler can build a dependency graph; the KB API does not need to change.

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
points. So `inject.sqli.error` is a `safe` check that tests GET parameters by
default and also tests POST forms at `--level intrusive`.

## Active injection

Injection is designed as a pipeline so that every technique benefits from
every improvement to discovery:

```
discovery checks ──► inject.Point (KB) ──► active checks ──► findings
 (crawl, forms,        (method, URL,        (sqli, xss, cmdi,
  later: JS, API        location, name,      ssti, path traversal,
  specs, HAR import)    original value)      open redirect, ...)
```

**Injection points** (`internal/inject`) describe one parameter in one request
shape: `query`, `body-form`, `header`, `cookie` today, with `path`, `json`,
`multipart`, and `xml` planned. `Point.Build(ctx, payload, mode)` produces the
mutated request (replace or append), and `Point.Baseline` produces the
unmodified one. Active checks never construct requests by hand, so a new
point location (e.g. JSON bodies) automatically extends every injection check.

**Detection strategies** an active check can use (error-based is implemented;
the rest are the planned building blocks):

1. **Error-based**: payload triggers a recognizable error not present in the
   baseline (`inject.sqli.error`).
2. **Reflection**: payload appears unencoded in a dangerous context (XSS);
   needs context-aware HTML/JS parsing of the response.
3. **Boolean/differential**: true and false conditions produce consistently
   different responses; needs response similarity scoring against the
   baseline, with repeat sampling to rule out dynamic content.
4. **Time-based**: a sleep payload delays the response proportionally; needs
   latency baselining and repeated confirmation. Always `intrusive`.
5. **Out-of-band**: payload triggers a DNS/HTTP callback to a collaborator
   server. Optional, configured with a callback domain.

Common helpers (baseline caching, similarity, timing confirmation, payload
encoding variants) belong in `internal/inject` so that individual checks stay
small. Findings from active checks carry the payload, the triggering evidence
fragment (`Highlight`), and a confidence level. A check should confirm with a
second, independent probe before reporting `certain`.

## HTTP client

`internal/httpx.Client` is created once per scan and passed to checks via
`env.HTTP`. It applies rate limiting, proxying (e.g. Burp), extra headers and
cookies (auth), a bounded body size, and request counting, and it buffers
request bodies so every exchange can become evidence. There is no cookie jar:
requests are independent so checks cannot interfere with each other through
server-set state. Authenticated scanning will be handled explicitly (session
setup in `recon`, injected via options), not by shared mutable state.

## Output

Writers implement `OnEvent` (streaming) and `Finish` (final report):

- `text`: human-readable summary.
- `json`: the full `finding.Report`, versioned by `schema_version`.
- `jsonl`: one event per line (`scan.start`, `check.start`, `finding`,
  `check.done`, `scan.done`), for long scans and agents acting on partial results.
- `sarif`: SARIF 2.1.0 for GitHub code scanning and similar tools.

Reports embed the catalog entries for every rule they reference, so they are
self-describing.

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

## Roadmap

Not yet built, roughly in order:

- **TLS:** raw ClientHello probing for protocol and cipher enumeration
  (Go's `crypto/tls` deliberately cannot negotiate legacy protocols), plus
  certificate and chain analysis with `crypto/x509`.
- **DNS:** CAA, DNSSEC, SRV, and related checks.
- **Content discovery:** known files and directories, with soft-404 detection.
- **Declarative checks:** YAML request/match definitions for simple checks
  (known files, version disclosure), so contributors can add them without Go.
- **More injection:** XSS (reflection), command injection, boolean and
  time-based SQLi, path traversal, SSTI, open redirect; JSON and path points.
- **CI features:** config file (`yawast.yml`), baselines and suppressions by
  fingerprint, GitHub Action, release builds and container image.
- **Agents:** `yawast mcp`, an MCP server exposing check listing, targeted
  scans, and rule explanations.
- **Data updates:** embedded version and fingerprint data with an explicit
  update command; the data version recorded in every report.
