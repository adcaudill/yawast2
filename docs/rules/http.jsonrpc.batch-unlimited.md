---
layout: doc
title: "JSON-RPC Batches Beside Sign-in Methods"
permalink: /rules/http.jsonrpc.batch-unlimited/
section: reference
rule: http.jsonrpc.batch-unlimited
description: "A JSON-RPC service with methods a client guesses at (sign-in, codes, passwords) answered a batch of 20 calls in one request."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.batch-unlimited</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/307.html">CWE-307</a></p>

## What it means

A JSON-RPC service with methods a client guesses at (sign-in, codes, passwords) answered a batch of 20 calls in one request. A batch can carry as many guesses as it likes, past rate limits and lockouts that count requests rather than calls. yawast's batch called a method that doesn't exist.

## How to fix it

Cap batch size (or refuse batches) and count every call in a batch against rate limits; refuse sign-in and code methods inside batches.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [JSON-RPC 2.0 Specification (Batch)](https://www.jsonrpc.org/specification#batch)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html)

## Related findings

- [JSON-RPC Endpoint Allows Any Origin](/rules/http.jsonrpc.cors/) (`http.jsonrpc.cors`)
- [JSON-RPC Method List Published](/rules/http.jsonrpc.discovery-exposed/) (`http.jsonrpc.discovery-exposed`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Method Accepts a Made-up Token](/rules/http.jsonrpc.fake-token-accepted/) (`http.jsonrpc.fake-token-accepted`)
- [JSON-RPC Control API Open to Anyone](/rules/http.jsonrpc.privileged-exposed/) (`http.jsonrpc.privileged-exposed`)
- [JSON-RPC Methods That Skip Authentication](/rules/http.jsonrpc.unauthenticated/) (`http.jsonrpc.unauthenticated`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
