---
layout: doc
title: "Debug Tool's Request Records Readable"
permalink: /rules/http.debug.data-readable/
section: reference
rule: http.debug.data-readable
description: "A debug tool's store of request records is readable: by the ID one of the scan's responses gave, yawast fetched the record the tool kept for that request (Clockwork's /__clockwork/, PHP DebugBar's /_debugbar/open, MiniProfiler's results, or Django Debug Toolbar's panels)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.debug.data-readable</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/489.html">CWE-489</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A debug tool's store of request records is readable: by the ID one of the scan's responses gave, yawast fetched the record the tool kept for that request (Clockwork's /__clockwork/, PHP DebugBar's /_debugbar/open, MiniProfiler's results, or Django Debug Toolbar's panels). The same store holds every user's requests, with their cookies and session tokens, form fields (passwords included), SQL, and the application's configuration and environment, which hold its secrets; IDs are often listed or guessable. The evidence names the tool and the record.

## How to fix it

Remove the tool from production builds, or limit it to developers' addresses; until then, treat the sessions and secrets it recorded as exposed and rotate them.

## How yawast finds it

The [`http.debug`](/checks/#http.debug) check (Debug output and tools): Finds debug logs in response headers (ChromeLogger, FirePHP), and debug toolbars and profilers (Symfony, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar), and checks whether the request data they store can be read. It runs at the safe level.

## References

- [Clockwork - Security](https://underground.works/clockwork/#docs-security)
- [Laravel Debugbar - configuration (enabled, only in local)](https://github.com/barryvdh/laravel-debugbar#installation)
- [CWE-489](https://cwe.mitre.org/data/definitions/489.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Symfony Profiler Exposed](/rules/app.symfony.profiler/) (`app.symfony.profiler`)
- [Debug Log Sent in Response Headers](/rules/http.debug.log-headers/) (`http.debug.log-headers`)
- [Debug Toolbar or Profiler Active](/rules/http.debug.toolbar/) (`http.debug.toolbar`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
