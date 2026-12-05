---
layout: doc
title: "Secret Exposed in a Response"
permalink: /rules/http.content.secret/
section: reference
rule: http.content.secret
description: "A page, file, script, or source map the site serves contains a credential that grants access on its own: a private key, a cloud or SaaS API token (GitHub, GitLab, Slack, Stripe, SendGrid, Twilio, npm, OpenAI, Anthropic, and others), an AWS secret access key, an Azure storage key, a webhook URL, or a database connection string with a password."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.content.secret</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A page, file, script, or source map the site serves contains a credential that grants access on its own: a private key, a cloud or SaaS API token (GitHub, GitLab, Slack, Stripe, SendGrid, Twilio, npm, OpenAI, Anthropic, and others), an AWS secret access key, an Azure storage key, a webhook URL, or a database connection string with a password. Anyone who loads the response can use it. The evidence names the type and shows the value masked.

## Impact

Anyone who loads the page or script gets a working credential: depending on the service, they can read or change data, send email or payments in your name, or run up costs on your account.

## How it works

A response contains a credential that grants access on its own (an API
token, a private key, a connection string with a password), usually because a
server-side secret was built into client-side code or left in a source map.
The finding shows the value masked, and its type.

## How to fix it

Revoke and rotate the credential first: it has been public for as long as
the page has been served. Then keep secrets on the server: client-side code
should call your backend, which holds the key. Check your build: tools such
as Vite and webpack inline environment variables (`import.meta.env`,
`process.env`) into bundles, and only variables meant to be public should be
exposed to client code. Remove source maps from production, or upload them
privately to your error-reporting service.

## How yawast finds it

The [`content.secrets`](/checks/#content.secrets) check (Secrets in responses): Finds credentials in collected pages and scripts: private keys, cloud and SaaS API tokens, webhooks, and connection strings with passwords. It runs at the passive level.

## References

- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [API Key in a Response](/rules/http.content.api-key/) (`http.content.api-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
