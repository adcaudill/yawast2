---
layout: doc
title: "JSON-RPC Method Accepts a Made-up Token"
permalink: /rules/http.jsonrpc.fake-token-accepted/
section: reference
rule: http.jsonrpc.fake-token-accepted
description: "A JSON-RPC method refused a call without credentials, but answered one with a made-up bearer token (random characters, or an unsigned JWT with alg none)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.fake-token-accepted</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

A JSON-RPC method refused a call without credentials, but answered one with a made-up bearer token (random characters, or an unsigned JWT with alg none). The service checks that a token is there, not that it's valid.

## How to fix it

Validate every token's signature (refusing alg none), expiry, issuer, and audience, or look it up; refuse invalid ones before dispatch.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [OWASP - JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [JSON-RPC Batches Beside Sign-in Methods](/rules/http.jsonrpc.batch-unlimited/) (`http.jsonrpc.batch-unlimited`)
- [JSON-RPC Endpoint Allows Any Origin](/rules/http.jsonrpc.cors/) (`http.jsonrpc.cors`)
- [JSON-RPC Method List Published](/rules/http.jsonrpc.discovery-exposed/) (`http.jsonrpc.discovery-exposed`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Control API Open to Anyone](/rules/http.jsonrpc.privileged-exposed/) (`http.jsonrpc.privileged-exposed`)
- [JSON-RPC Methods That Skip Authentication](/rules/http.jsonrpc.unauthenticated/) (`http.jsonrpc.unauthenticated`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
