---
layout: doc
title: Output formats
permalink: /output/
description: yawast's text, JSON, JSONL, SARIF, Markdown, JUnit, and HTML output, and the report schema.
lede: "`--format` picks the output: text for people, JSON, JSONL, or SARIF for machines, Markdown or JUnit for CI pages, and HTML for people. `-o` writes it to a file."
---

| Format | Use |
|---|---|
| `text` (default) | Reading. Colored in a terminal, plain when piped or written to a file, or with `NO_COLOR` set. |
| `json` | The full report, written when the scan ends. |
| `jsonl` | One event per line as the scan runs: for long scans, and for tools that act on partial results. |
| `sarif` | SARIF 2.1.0, for GitHub code scanning and other tools that read it. |
| `markdown` | A summary for CI job pages (`$GITHUB_STEP_SUMMARY`) and pull request comments: counts, and a table of new findings, most severe first (up to 100). |
| `html` | A self-contained report for people: a summary, then each finding with its description, impact, remediation, and evidence (the HTTP request and response, with the matched text marked), ready to copy into a penetration test report. It prints cleanly. See [Reporting](/reporting/). |
| `pdf` | The HTML report as a PDF, with page numbers and bookmarks for each section and finding, printed by headless Chrome or Chromium (found as for the browser checks, or `--browser`). Needs `-o` (or `--output-dir`), and is refused before the scan starts when no browser is found. See [Reporting](/reporting/). |
| `junit` | JUnit XML for CI test report views (GitLab, Jenkins, Azure DevOps): each finding is a failed test, suppressed or unchanged ones are skipped, and a failed check is an error. |

## The JSON report

```json
{
  "schema_version": "1.8.0",
  "tool": {"name": "yawast", "version": "{{ site.data.release.version }}"},
  "target": "https://staging.example.com/",
  "started_at": "2026-12-05T07:40:27Z",
  "finished_at": "2026-12-05T07:41:40Z",
  "findings": [ … ],
  "observations": [ … ],
  "checks": [ … ],
  "stats": {"requests": 1392, "findings_by_severity": {"high": 22, "medium": 15}},
  "rules": [ … ],
  "data_sources": [ … ]
}
```

- **`findings`**: each has a `rule_id`, `title`, `severity`, `confidence`, `check_id`, `location` (`url`, `method`, `parameter`, `parameter_in`), `evidence` (the HTTP request and response, `payload`, `highlight`, and `data`), and a stable `fingerprint`. With [ignore rules](/ci/#accepting-findings-ignore-rules), a matched finding has a `suppression` (`reason`, `match`, `expires`); with a [baseline](/ci/#failing-only-on-new-findings-baselines), each has a `baseline_state`: `new` or `unchanged`.
- **`observations`**: facts that are not problems, by `kind` (such as `technology`, `tls.certificate`, `mail.spf`), with a `subject`, `value`, `items`, and `data`.
- **`checks`**: every check's status (`ok`, `error`, or `skipped` with the reason), the notes it recorded about what limited its coverage, and, in [mail scans](/mail/), the `target` it ran against.
- **`rules`**: the catalog entry for each rule in `findings`, so the report describes itself.
- **`data_sources`**: the third-party data the scan used, with versions, so results can be reproduced.
- **`stats`**: requests sent, findings by severity, `suppressed` and `unchanged` counts, `out_of_scope_requests`: requests not sent because `--include-url` or `--exclude-url` excluded them, and `failed_requests`: requests that got no response (a connection error or timeout) even after retries, so a check didn't get their results.
- **`incomplete`**: set, with the reason, when the scan stopped early.

The report's [JSON Schema](/schema/report.json) describes every field, for validating reports or generating types. `schema_version` changes whenever the report does. So far each change has only added fields (observations in 1.3.0, `checks[].target` in 1.4.0, `stats.out_of_scope_requests`, `findings[].suppression`, `findings[].baseline_state`, and their counts in 1.5.0, `rules[].impact`, `rules[].details`, `evidence.label`, `evidence.related`, `stats.failed_requests`, and `level`, the scan's maximum intrusiveness, in 1.6.0, `rules[].compliance` and the `compliance` section (with `--compliance`) in 1.7.0, `stats.throttled_routes` and `evidence.diff` in 1.8.0).

## JSONL events

Each line is one event: `scan.start`, `check.start`, `check.done`, `finding`, `observation`, or `scan.done` (with the stats).

```json
{"type":"finding","time":"2026-12-05T07:40:31Z","finding":{"rule_id":"http.files.git","severity":"high", … }}
```
