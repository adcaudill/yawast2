---
layout: doc
title: "Debug Log Sent in Response Headers"
permalink: /rules/http.debug.log-headers/
section: reference
rule: http.debug.log-headers
description: "The server sends its debug log to the client in response headers: ChromeLogger (X-ChromeLogger-Data, X-ChromePhp-Data, base64 JSON for a browser extension) or FirePHP's Wildfire protocol (X-Wf-*)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.debug.log-headers</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/215.html">CWE-215</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/532.html">CWE-532</a></p>

## What it means

The server sends its debug log to the client in response headers: ChromeLogger (X-ChromeLogger-Data, X-ChromePhp-Data, base64 JSON for a browser extension) or FirePHP's Wildfire protocol (X-Wf-*). Anyone who requests a page reads what the application logs, which commonly includes queries, file paths, variables, and secrets. The evidence names the tool and the number of entries, with the first, cut short.

## How to fix it

Turn the logger off in production (remove the ChromeLogger or FirePHP handler, or enable it only for authenticated developers), and keep debug logging on the server.

## How yawast finds it

The [`http.debug`](/checks/#http.debug) check (Debug output and tools): Finds debug logs in response headers (ChromeLogger, FirePHP), and debug toolbars and profilers (Symfony, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar), and checks whether the request data they store can be read. It runs at the safe level.

## References

- [ZAP - X-ChromeLogger-Data (XCOLD) Header Information Leak (10052)](https://www.zaproxy.org/docs/alerts/10052/)
- [ChromeLogger protocol](https://craig.is/writing/chrome-logger/techspecs)
- [CWE-215](https://cwe.mitre.org/data/definitions/215.html)
- [CWE-532](https://cwe.mitre.org/data/definitions/532.html)

## Related findings

- [Symfony Profiler Exposed](/rules/app.symfony.profiler/) (`app.symfony.profiler`)
- [Debug Tool's Request Records Readable](/rules/http.debug.data-readable/) (`http.debug.data-readable`)
- [Debug Toolbar or Profiler Active](/rules/http.debug.toolbar/) (`http.debug.toolbar`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
