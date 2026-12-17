---
layout: doc
title: "JSON-RPC Control API Open to Anyone"
permalink: /rules/http.jsonrpc.privileged-exposed/
section: reference
rule: http.jsonrpc.privileged-exposed
description: "A product's JSON-RPC API answers without credentials, and what it answers gives control: an Ethereum client's admin, debug, personal, or miner namespaces (and accounts it holds keys for), aria2 without --rpc-secret (downloading any URL into any folder it can write), Kodi's control API, or Bitcoin Core's RPC (wallet and node control)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.jsonrpc.privileged-exposed</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/306.html">CWE-306</a></p>

## What it means

A product's JSON-RPC API answers without credentials, and what it answers gives control: an Ethereum client's admin, debug, personal, or miner namespaces (and accounts it holds keys for), aria2 without --rpc-secret (downloading any URL into any folder it can write), Kodi's control API, or Bitcoin Core's RPC (wallet and node control). yawast called one harmless method to identify it; the evidence names what's open. Exposed node and download-manager RPCs are found and abused within hours of going online.

## How to fix it

Bind the RPC to 127.0.0.1, or put it behind authentication: aria2's --rpc-secret, Kodi's web server password, Bitcoin Core's rpcauth; enable only the Ethereum namespaces clients need (eth, net, web3: --http.api), never admin, debug, or personal on a reachable interface, and don't keep unlocked accounts on a node.

## How yawast finds it

The [`http.jsonrpc`](/checks/#http.jsonrpc) check (JSON-RPC services): Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the parameters of methods an OpenRPC document describes injection points. It runs at the safe level.

## References

- [Geth - JSON-RPC Server (security)](https://geth.ethereum.org/docs/interacting-with-geth/rpc)
- [aria2 - RPC interface (--rpc-secret)](https://aria2.github.io/manual/en/html/aria2c.html#rpc-interface)
- [CWE-306](https://cwe.mitre.org/data/definitions/306.html)

## Related findings

- [JSON-RPC Batches Beside Sign-in Methods](/rules/http.jsonrpc.batch-unlimited/) (`http.jsonrpc.batch-unlimited`)
- [JSON-RPC Endpoint Allows Any Origin](/rules/http.jsonrpc.cors/) (`http.jsonrpc.cors`)
- [JSON-RPC Method List Published](/rules/http.jsonrpc.discovery-exposed/) (`http.jsonrpc.discovery-exposed`)
- [JSON-RPC Errors Give Away Internal Details](/rules/http.jsonrpc.error-details/) (`http.jsonrpc.error-details`)
- [JSON-RPC Method Accepts a Made-up Token](/rules/http.jsonrpc.fake-token-accepted/) (`http.jsonrpc.fake-token-accepted`)
- [JSON-RPC Methods That Skip Authentication](/rules/http.jsonrpc.unauthenticated/) (`http.jsonrpc.unauthenticated`)
- [JSON-RPC Service Answers Without Credentials](/rules/http.jsonrpc.unauthenticated-service/) (`http.jsonrpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
