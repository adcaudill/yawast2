---
layout: doc
title: "Cloud Metadata Reachable Through the Site"
permalink: /rules/inject.ssrf.cloud-metadata/
section: reference
rule: inject.ssrf.cloud-metadata
description: "Given the address of the cloud's instance metadata service, the site fetched it and showed its index."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ssrf.cloud-metadata</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/918.html">CWE-918</a></p>

## What it means

Given the address of the cloud's instance metadata service, the site fetched it and showed its index. Through the same input, anyone can read the instance's metadata: on AWS without IMDSv2, the temporary credentials of the instance's role (under iam/security-credentials/), and with them whatever that role may do in the account; elsewhere, user data that often holds secrets.

## How to fix it

Fetch only URLs on an allow-list of hosts, resolve them and refuse private, loopback, and link-local addresses (169.254.0.0/16, and 100.100.100.200) at connection time, and don't follow redirects to them. On AWS, require IMDSv2 (session tokens) and set its hop limit to 1.

## How yawast finds it

The [`http.host-routing`](/checks/#http.host-routing) check (Routing-based SSRF (Host header)): Requests the target with another host in the Host header, and reports the front end fetching that host: an outside page, a cloud metadata index, or (with --oob) an out-of-band host. It runs at the safe level.

The [`http.open-proxy`](/checks/#http.open-proxy) check (Open proxy): Sends requests for other hosts (absolute URLs, and CONNECT) and reports the server fetching an outside page, a cloud metadata index, or (with --oob) an out-of-band host for them. It runs at the safe level.

The [`inject.ssrf`](/checks/#inject.ssrf) check (Server-side request forgery): Gives inputs that hold a URL or a host the target's own pages (directly and through the loopback address, with filter bypasses), file: URLs, the clouds' metadata indexes, and a closed local port, reporting what only a fetch could show; with --oob, an out-of-band host, in inputs and in the headers servers fetch or look up (Referer, the forwarding headers, X-Wap-Profile), reported when the server looks it up or fetches it. It runs at the safe level.

## References

- [OWASP - Server-Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [AWS - Use IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)
- [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

## Related findings

- [Routing-Based SSRF (Host Header)](/rules/http.host-header.routing/) (`http.host-header.routing`)
- [Open Proxy](/rules/http.open-proxy/) (`http.open-proxy`)
- [Server-Side Request Forgery](/rules/inject.ssrf/) (`inject.ssrf`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
