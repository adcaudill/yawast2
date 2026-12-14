---
layout: doc
title: "Debug Toolbar or Profiler Active"
permalink: /rules/http.debug.toolbar/
section: reference
rule: http.debug.toolbar
description: "A debug toolbar or profiler records the site's requests and announces itself in responses: Symfony's profiler (X-Debug-Token), Clockwork (X-Clockwork-Id), PHP DebugBar or Laravel Debugbar, MiniProfiler (X-MiniProfiler-Ids), or Django Debug Toolbar, shown to anyone who requests a page."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.debug.toolbar</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/489.html">CWE-489</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/215.html">CWE-215</a></p>

## What it means

A debug toolbar or profiler records the site's requests and announces itself in responses: Symfony's profiler (X-Debug-Token), Clockwork (X-Clockwork-Id), PHP DebugBar or Laravel Debugbar, MiniProfiler (X-MiniProfiler-Ids), or Django Debug Toolbar, shown to anyone who requests a page. The application runs with development tooling on; the tool stores every request, with its headers, cookies, session, SQL, and configuration. Its stored records weren't readable to yawast by the ID the response gave (where it gave one): see http.debug.data-readable for when they are.

## How to fix it

Remove debug toolbars and profilers from production builds (or limit them to developers' addresses with the tool's own setting), and run the application in its production mode.

## How yawast finds it

The [`http.debug`](/checks/#http.debug) check (Debug output and tools): Finds debug logs in response headers (ChromeLogger, FirePHP), and debug toolbars and profilers (Symfony, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar), and checks whether the request data they store can be read. It runs at the safe level.

## References

- [ZAP - X-Debug-Token Information Leak (10056)](https://www.zaproxy.org/docs/alerts/10056/)
- [CWE-489](https://cwe.mitre.org/data/definitions/489.html)
- [CWE-215](https://cwe.mitre.org/data/definitions/215.html)

## Related findings

- [Symfony Profiler Exposed](/rules/app.symfony.profiler/) (`app.symfony.profiler`)
- [Debug Tool's Request Records Readable](/rules/http.debug.data-readable/) (`http.debug.data-readable`)
- [Debug Log Sent in Response Headers](/rules/http.debug.log-headers/) (`http.debug.log-headers`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
