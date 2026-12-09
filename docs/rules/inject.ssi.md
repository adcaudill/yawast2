---
layout: doc
title: "Server-Side Include (SSI) Injection"
permalink: /rules/inject.ssi/
section: reference
rule: inject.ssi
description: "A request parameter reaches a page that the server parses for server-side include directives (Apache httpd's mod_include, nginx's ssi module, IIS): directives in the input run."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ssi</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/97.html">CWE-97</a></p>

## What it means

A request parameter reaches a page that the server parses for server-side include directives (Apache httpd's mod_include, nginx's ssi module, IIS): directives in the input run. Where exec is enabled, one runs a command on the server; include reads files and other pages; echo shows server variables. yawast confirmed it with directives that do nothing outside the response: set and echo of a variable of its own, whose joined markers aren't in what was sent, or an unknown directive answered with the server's SSI error text.

## How to fix it

Encode output for HTML, so `&lt;!--#` can't come from input; turn SSI off where it isn't needed (mod_include's output filter, nginx's ssi), and never parse responses that hold user input. Where SSI must stay, turn exec off (IncludesNOEXEC).

## How yawast finds it

The [`inject.ssi`](/checks/#inject.ssi) check (Server-side and edge side include injection): Appends SSI set and echo directives, an unknown SSI directive, and an ESI remove block to each parameter: the markers they join, or SSI's error text, show a server (Apache httpd, nginx) or cache (Varnish, CDNs) processing the input. Nothing is executed or included. It runs at the safe level.

## References

- [OWASP - Server-Side Includes (SSI) Injection](https://owasp.org/www-community/attacks/Server-Side_Includes_(SSI)_Injection)
- [CWE-97](https://cwe.mitre.org/data/definitions/97.html)

## Related findings

- [Edge Side Include (ESI) Injection](/rules/inject.esi/) (`inject.esi`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
