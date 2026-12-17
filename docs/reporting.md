---
layout: doc
title: Reporting
permalink: /reporting/
description: yawast's HTML report, as a vulnerability scan report for the teams who fix the findings, and as evidence for a penetration test report.
lede: "`--format html` turns a scan into a report people can read: every finding with what it means, how to fix it, and the requests and responses that prove it. It works as a scan report on its own, and as the starting point for a penetration test report."
---

## Producing the report

```sh
# Straight from a scan
yawast scan https://staging.example.com/ --format html -o report.html

# Or keep the JSON, and render the report from it
yawast scan https://staging.example.com/ --format json -o scan.json
yawast report scan.json --format html -o report.html
```

The second form is the one to use most of the time. The JSON report holds everything, and `yawast report` renders it in any format (HTML, SARIF, Markdown, and the rest) without scanning again, so one scan gives you the report, the SARIF for code scanning, and a baseline for the next scan.

The HTML report is a single file. Styles are built in, nothing loads from the network, and it opens in any browser, so you can attach it to a ticket, keep it as a CI artifact, or send it to someone. For a PDF, use `--format pdf`:

```sh
yawast report scan.json --format pdf -o report.pdf
```

It's the same report in its print layout: the buttons dropped, each message's highlighted excerpt shown, page numbers at the foot of each page, and a bookmark for each section and finding. yawast prints it with headless Chrome or Chromium, found as for the [browser checks](/web/) (or named with `--browser`), with scripts off and every network request refused, so nothing in the evidence can run or load anything. Without a browser, yawast says so before scanning.

## What's in it

![The summary of an HTML report: counts by severity, and a list of findings with their locations](/assets/img/report-summary.png)

**The summary** lists the target, when the scan ran, how many requests it sent, and the findings by severity, most severe first, each linked to its details. Findings accepted with [ignore rules](/ci/#accepting-findings-ignore-rules) or unchanged from a [baseline](/ci/#failing-only-on-new-findings-baselines) aren't counted, but stay in the report, marked, so accepted risk stays on record. If the scan stopped early or lost its signed-in session, the report says so at the top.

**Each finding** has:

- **What and where.** The title, severity, and confidence; the method and URL; the parameter and where it was sent (query, form body, JSON, header, cookie, path); and which check found it, and when.
- **What it means.** The rule's description, its impact, and how to fix it, with references and CWE links. Every rule has [a page on this site](/rules/) with more, often with fixes for common platforms.
- **The evidence.** The payload, the text that showed the problem, the values the check recorded, and the HTTP requests and responses.
- **A fingerprint.** A stable ID for the finding, the same in every scan, for tracking it across reports, retests, and tickets.

**The appendix** lists every check, whether it ran, and anything that limited it (no forms found, no browser available, a login that failed), along with what the scan learned about the site, such as its technologies and certificates. That's the coverage statement: what was tested, and what wasn't.

## The evidence

A finding is only as good as what supports it. The report shows each request and response as a raw HTTP message, with the part that proves the finding highlighted:

![The evidence for a boolean-based SQL injection: the payloads, the lengths of the three responses, and the false condition's request and response, with the differing text highlighted](/assets/img/report-evidence.png)

- **Raw HTTP messages.** The request line, headers, and body, and the response's status, headers, and body, written as HTTP/1.1 from what yawast recorded. Each has a **Copy** button that copies the whole message.
- **The proof, highlighted.** The database error, the reflected script, the exposed key: whatever showed the problem is highlighted in the response. Long responses show the part around it, with the whole message one click away.
- **Every exchange the finding rests on.** Some findings depend on comparing responses. Boolean-based SQL injection, shown above, includes the false condition, the true condition, and the original request, with the response lengths and the text that differs. A reader can see the comparison for themselves rather than take it on trust.
- **Credentials kept out.** Credentials yawast was given or signed in with (values from `--header` and `--cookie`, the login password, and the session it got) are replaced with `[redacted]` wherever they appear. Credentials a finding is about, such as a key exposed in a page, are masked.

Bodies are stored up to 4 KB; a longer one is marked as truncated.

## As a vulnerability scan report

For the teams who fix the findings, the report answers the questions they ask: what's wrong, where, how bad it is, how to fix it, and how to check the fix. Findings come most severe first, each with the request that shows it, so a developer can reproduce it without a security tool.

In CI, keep it as an artifact of the job, next to the SARIF:

```yaml
- uses: adcaudill/yawast2/action@v{{ site.data.release.version }}
  with:
    target: http://localhost:3000/
    profile: app
- if: always()
  run: yawast report yawast.json --format html -o yawast-report.html
- if: always()
  uses: actions/upload-artifact@v7
  with:
    name: yawast-report
    path: yawast-report.html
```

When findings are fixed, the next scan shows it: run it with `--baseline` and the previous report, and findings still there are marked unchanged. A finding that's gone is likely fixed; the appendix confirms the check that found it still ran.

## For a penetration test

A penetration test report needs, for each finding, a description, the impact, the fix, and evidence a reader can follow. yawast's report has all four, so it saves a tester time in two places: finding the common issues across the whole site, and writing them up.

**Run it early.** Start a scan when the engagement starts, and let it cover the breadth (headers, cookies, TLS, exposed files, injection in every parameter it can find) while you work on what a scanner can't: business logic, authorization, chained issues. [Signing in](/web/#signing-in) lets it cover far more of the application.

**Verify, then report.** A scanner's finding is a lead until a tester confirms it, and the confidence level says how much work that takes:

- `certain`: the response itself proves it, such as a database error caused by the payload, or an exposed `.git` directory.
- `firm`: consistent evidence over repeated requests, such as true and false conditions that differ the same way each time, or delays that follow an injected sleep.
- `tentative`: worth a look, but it needs a person to decide.

**Reproduce, and take it further.** Copy a request into Burp Repeater, curl, or your tool of choice to reproduce the finding, then go as far as the engagement allows. yawast stops at proving a problem exists; it doesn't extract data or run commands.

**Write it up.** The title, description, impact, and remediation are a starting draft in plain language; the rule's page on this site has more. The evidence is ready to paste: the request, the response with the proof highlighted, and the values the check recorded. Adjust the severity for the context: a finding on an internal tool can matter less than the same one on a login page.

**Retest.** When the client says it's fixed, scan again with `--baseline` and the original report. Findings still present are marked unchanged, and the fingerprints tie them to the original report. For a finding that's gone, the appendix shows the check that found it still ran, and the original request from the report reproduces the test by hand.

## Other formats

The HTML report is for people. For tools, use JSON (the full report, with a [published schema](/schema/report.json)), SARIF for code scanning, or Markdown for a summary on a CI job page or pull request. [Output formats](/output/) covers them all.
