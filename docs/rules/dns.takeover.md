---
layout: doc
title: "Subdomain Takeover"
permalink: /rules/dns.takeover/
section: reference
rule: dns.takeover
description: "A host name in the domain is a CNAME to something that no longer exists: a cloud resource that was deleted (the service's name does not resolve, or the service answers that there is no such site), or a domain that is not registered."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>dns.takeover</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/350.html">CWE-350</a></p>

## What it means

A host name in the domain is a CNAME to something that no longer exists: a cloud resource that was deleted (the service's name does not resolve, or the service answers that there is no such site), or a domain that is not registered. Anyone can create that resource in their own account, or register that domain, and then serve their content under your host name: phishing pages, malware, cookie theft for the parent domain, and certificates issued for the name. The evidence shows the CNAME chain, the service, and why it is claimable. Services marked as edge cases need extra conditions to claim (lower confidence).

## Impact

An attacker can claim the resource your DNS still points at and serve any content under your host name: convincing phishing pages, malware, scripts that read cookies scoped to your domain, and certificates issued for the name.

## How it works

A host name is a CNAME to a cloud resource that no longer exists (an app,
bucket, or site that was deleted), or to a domain that isn't registered.
Many services let anyone create a resource with that name, and then answer
for your host. The finding shows the CNAME chain, the service, and why it is
claimable.

## How to fix it

Remove the DNS record, or point it at a resource you own. Make removing DNS
records part of decommissioning cloud resources, and review records pointing
at third-party services regularly.

## How yawast finds it

The [`dns.takeover`](/checks/#dns.takeover) check (Subdomain takeover): Follows the CNAMEs of the host name (and subdomains found by dns.subdomains) and reports those pointing at deleted cloud resources or unregistered domains. It runs at the passive level.

## References

- [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
- [CWE-350](https://cwe.mitre.org/data/definitions/350.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
