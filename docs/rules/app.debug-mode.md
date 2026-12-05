---
layout: doc
title: "Framework Debug Mode Enabled"
permalink: /rules/app.debug-mode/
section: reference
rule: app.debug-mode
description: "A response is a framework's debug page, so the application runs with debugging on: Django (DEBUG = True), Rails (development error pages), Symfony (the debug exception page), Laravel (Whoops or Ignition), or Werkzeug (the interactive traceback)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.debug-mode</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/489.html">CWE-489</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/215.html">CWE-215</a></p>

## What it means

A response is a framework's debug page, so the application runs with debugging on: Django (DEBUG = True), Rails (development error pages), Symfony (the debug exception page), Laravel (Whoops or Ignition), or Werkzeug (the interactive traceback). Debug pages show source code, settings, environment variables, URL patterns, and SQL, and some run code. The evidence names the framework and the response.

## How to fix it

Turn debugging off in production (DEBUG = False, RAILS_ENV=production, APP_ENV=prod, APP_DEBUG=false, FLASK_DEBUG=0).

## How yawast finds it

The [`apps.debug-mode`](/checks/#apps.debug-mode) check (Framework debug mode): Recognizes the debug pages of Django, Rails, Symfony, Laravel, and Werkzeug in collected responses, including error pages triggered during the scan. It runs at the passive level.

## References

- [CWE-489](https://cwe.mitre.org/data/definitions/489.html)
- [CWE-215](https://cwe.mitre.org/data/definitions/215.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
