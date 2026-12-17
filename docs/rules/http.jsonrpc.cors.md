---
layout: doc
title: "JSON-RPC Endpoint Allows Any Origin"
permalink: /rules/http.jsonrpc.cors/
section: reference
rule: http.jsonrpc.cors
description: "A JSON-RPC endpoint's preflight answer lets a page on any site call it (it allows * or echoes a foreign Origin)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.cors</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

A JSON-RPC endpoint's preflight answer lets a page on any site call it (it allows * or echoes a foreign Origin). A page a visitor opens can call the endpoint from their browser, including one on their own machine or network: a local node or download manager with an open RPC is taken over this way (geth's --http.corsdomain "*", aria2's --rpc-allow-origin-all).

## How to fix it

Allow only your own front ends' origins, or none for an RPC no page should call; never * on an endpoint without authentication.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [Geth - Command-line options (--http.corsdomain)](https://geth.ethereum.org/docs/fundamentals/command-line-options)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [JSON-RPC Batches Beside Sign-in Methods](/rules/http.jsonrpc.batch-unlimited/) (`http.jsonrpc.batch-unlimited`)
- [JSON-RPC Method List Published](/rules/http.jsonrpc.discovery-exposed/) (`http.jsonrpc.discovery-exposed`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Method Accepts a Made-up Token](/rules/http.jsonrpc.fake-token-accepted/) (`http.jsonrpc.fake-token-accepted`)
- [JSON-RPC Control API Open to Anyone](/rules/http.jsonrpc.privileged-exposed/) (`http.jsonrpc.privileged-exposed`)
- [JSON-RPC Methods That Skip Authentication](/rules/http.jsonrpc.unauthenticated/) (`http.jsonrpc.unauthenticated`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
