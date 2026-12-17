---
layout: doc
title: "JSON-RPC Method List Published"
permalink: /rules/http.jsonrpc.discovery-exposed/
section: reference
rule: http.jsonrpc.discovery-exposed
description: "A JSON-RPC service hands anyone its list of methods: an OpenRPC document (rpc.discover, or openrpc.json) with each method's parameters, or system.listMethods."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.discovery-exposed</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

A JSON-RPC service hands anyone its list of methods: an OpenRPC document (rpc.discover, or openrpc.json) with each method's parameters, or system.listMethods. That can be intended, for a public API; if not, it's a map of internal and administrative methods to try.

## How to fix it

Serve the method list only to authenticated developers, or remove internal methods from it; publish documentation separately.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [OpenRPC - Service Discovery Method](https://spec.open-rpc.org/#service-discovery-method)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [JSON-RPC Batches Beside Sign-in Methods](/rules/http.jsonrpc.batch-unlimited/) (`http.jsonrpc.batch-unlimited`)
- [JSON-RPC Endpoint Allows Any Origin](/rules/http.jsonrpc.cors/) (`http.jsonrpc.cors`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Method Accepts a Made-up Token](/rules/http.jsonrpc.fake-token-accepted/) (`http.jsonrpc.fake-token-accepted`)
- [JSON-RPC Control API Open to Anyone](/rules/http.jsonrpc.privileged-exposed/) (`http.jsonrpc.privileged-exposed`)
- [JSON-RPC Methods That Skip Authentication](/rules/http.jsonrpc.unauthenticated/) (`http.jsonrpc.unauthenticated`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
