---
layout: doc
title: "gRPC-Web Service Allows Any Origin"
permalink: /rules/http.grpc.web-cors/
section: reference
rule: http.grpc.web-cors
description: "A gRPC-Web service's preflight answer lets a page on any site call it: it echoes a foreign Origin (or allows * with credentials)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.web-cors</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/942.html">CWE-942</a></p>

## What it means

A gRPC-Web service's preflight answer lets a page on any site call it: it echoes a foreign Origin (or allows * with credentials). A page on another site can call the service's methods from a visitor's browser, with their cookies and whatever credentials the browser adds, and read the answers. Copying an allow-all origin function into a gRPC-Web proxy or wrapper is a common cause.

## How to fix it

Allow only the origins of your own front ends (a fixed list in the gRPC-Web proxy's or wrapper's CORS settings), never every origin with credentials.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [gRPC-Web protocol](https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md)
- [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Methods Exposed as JSON by a Gateway](/rules/http.grpc.gateway-exposed/) (`http.grpc.gateway-exposed`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
