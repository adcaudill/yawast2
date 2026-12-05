---
layout: post
title: "yawast 0.15: ready for CI, and testing a lot more"
date: 2026-12-05 15:00:00 -0500
author: 'Adam Caudill'
description: yawast 0.15 adds what running it in CI needs (a config file, baselines, ignore rules, URL scoping, a GitHub Action, and container images) and tests APIs, new parameter types, and new classes of vulnerability.
---

yawast 0.14 was built for automation; 0.15 is about making that practical. A scanner in a pipeline has to fit the way teams work: its settings live in the repository, it fails a build only for something new, it stays away from what it must not touch, and it's one line to add. This release does all of that, and tests a great deal more along the way.

### Built for the pipeline

- **A GitHub Action.** `uses: adcaudill/yawast2/action@v0.15.0` installs yawast (checksum verified), scans, writes SARIF for code scanning and a summary on the job page, and fails the step on findings at or above `fail-on`. There are [container images](/installation/#container-image) too, including one with Chromium for scans that sign in or render JavaScript applications.
- **Settings in the repository.** `--config yawast.yaml` takes the same options as the command line, with secrets read from environment variables, so they stay in your CI system's secret store.
- **Fail on what's new.** Accepted findings can be ignored by fingerprint, rule, or URL, each with a reason and an expiry date, so they come back for review. `--baseline` compares against a previous report, so a pull request fails only on what it introduced.
- **Stay in scope.** `--exclude-url /logout,/admin/` keeps every request, from the crawler and every check, away from what a scan must not touch.

The [CI guide](/ci/) covers it all, with GitHub Actions and GitLab examples.

### Testing more

- **APIs from their descriptions.** OpenAPI and Swagger documents (found on the site, behind Swagger UI, or given as files) and GraphQL schemas become test targets, so an API no page calls is still tested.
- **More of each request.** IDs in URL paths, multipart forms, and XML bodies are now tested by every injection check.
- **New classes of injection.** Path traversal, server-side template injection, CRLF injection, XML external entities, Host header injection, and web cache poisoning.
- **What a site gives away.** Credentials in pages, scripts, and source maps; weak JSON Web Tokens; exposed credential files, debug tooling, and administration consoles; framework debug modes.
- **And more.** Subdomain takeover and zone transfers in DNS, CSRF, cookie prefixes, HTTPS redirects, security.txt, and certificate chains Chrome will distrust next year.

One fix deserves its own line: credentials passed with `--header` or `--cookie` are now redacted from reports. Before, they appeared in the evidence of every finding, which matters if you upload SARIF to code scanning; if you scanned with a token this way, consider rotating it.

### Getting it

```sh
brew upgrade yawast
docker pull ghcr.io/adcaudill/yawast
```

Or download it from the [releases page](https://github.com/adcaudill/yawast2/releases/tag/v0.15.0). The full list of changes is in the [changelog](/changelog/).
