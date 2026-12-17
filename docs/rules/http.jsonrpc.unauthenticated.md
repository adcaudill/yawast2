---
layout: doc
title: "JSON-RPC Methods That Skip Authentication"
permalink: /rules/http.jsonrpc.unauthenticated/
section: reference
rule: http.jsonrpc.unauthenticated
description: "Called without any credentials, some of a JSON-RPC service's methods refused (an HTTP 401 or 403, or an error saying so) while others answered: the service checks credentials, but not for these."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.unauthenticated</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

Called without any credentials, some of a JSON-RPC service's methods refused (an HTTP 401 or 403, or an error saying so) while others answered: the service checks credentials, but not for these. yawast calls only read-only methods this way.

## How to fix it

Authenticate in one place every call passes (middleware before the method dispatcher), denying by default, with public methods listed as exceptions.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [JSON-RPC 2.0 Specification](https://www.jsonrpc.org/specification)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [JSON-RPC Batches Beside Sign-in Methods](/rules/http.jsonrpc.batch-unlimited/) (`http.jsonrpc.batch-unlimited`)
- [JSON-RPC Endpoint Allows Any Origin](/rules/http.jsonrpc.cors/) (`http.jsonrpc.cors`)
- [JSON-RPC Method List Published](/rules/http.jsonrpc.discovery-exposed/) (`http.jsonrpc.discovery-exposed`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Method Accepts a Made-up Token](/rules/http.jsonrpc.fake-token-accepted/) (`http.jsonrpc.fake-token-accepted`)
- [JSON-RPC Control API Open to Anyone](/rules/http.jsonrpc.privileged-exposed/) (`http.jsonrpc.privileged-exposed`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
