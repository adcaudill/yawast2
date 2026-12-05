---
layout: doc
title: "API Key in a Response"
permalink: /rules/http.content.api-key/
section: reference
rule: http.content.api-key
description: "A response contains a key that is often public by design but should be restricted: a Google API key (browser keys for Maps and similar services are meant to be visible, but an unrestricted key can be used by anyone, on your bill), or an AWS access key ID, which identifies an account and user but is not usable without its secret."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.api-key</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A response contains a key that is often public by design but should be restricted: a Google API key (browser keys for Maps and similar services are meant to be visible, but an unrestricted key can be used by anyone, on your bill), or an AWS access key ID, which identifies an account and user but is not usable without its secret.

## How to fix it

Restrict browser keys to your sites (HTTP referrers) and to the APIs they need; for AWS, find out why the key ID is published and whether its secret is exposed too.

## How yawast finds it

The [`content.secrets`](/checks/#content.secrets) check (Secrets in responses): Finds credentials in collected pages and scripts: private keys, cloud and SaaS API tokens, webhooks, and connection strings with passwords. It runs at the passive level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Secret Exposed in a Response](/rules/http.content.secret/) (`http.content.secret`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
