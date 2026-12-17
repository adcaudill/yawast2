---
layout: doc
title: "gRPC Methods Exposed as JSON by a Gateway"
permalink: /rules/http.grpc.gateway-exposed/
section: reference
rule: http.grpc.gateway-exposed
description: "The web front end answers gRPC methods as JSON at their gRPC paths (POST /package.Service/Method), so a transcoding gateway maps every method, not only those given REST routes: grpc-gateway with generate_unbound_methods, Envoy's gRPC-JSON transcoder with auto_mapping, a pass-through route, or a Connect server's JSON."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.grpc.gateway-exposed</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/749.html">CWE-749</a></p>

## What it means

The web front end answers gRPC methods as JSON at their gRPC paths (POST /package.Service/Method), so a transcoding gateway maps every method, not only those given REST routes: grpc-gateway with generate_unbound_methods, Envoy's gRPC-JSON transcoder with auto_mapping, a pass-through route, or a Connect server's JSON. Internal and administrative methods meant for other services become reachable over plain HTTP, past proxies and policies that filter gRPC. The evidence lists the methods that answered.

## How to fix it

Map only the methods meant for REST (google.api.http options), and turn off generate_unbound_methods or auto_mapping; have the gateway refuse unknown methods (Envoy's reject_unknown_method), and keep internal services on an internal listener.

## How yawast finds it

The [`http.grpc`](/checks/#http.grpc) check (gRPC services): Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own calls, without a schema) injection points. It runs at the safe level.

## References

- [grpc-gateway - generate_unbound_methods](https://grpc-ecosystem.github.io/grpc-gateway/docs/mapping/customizing_your_gateway/)
- [Envoy - gRPC-JSON transcoder](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/grpc_json_transcoder_filter)
- [CWE-749](https://cwe.mitre.org/data/definitions/749.html)

## Related findings

- [gRPC Admin Services Exposed](/rules/http.grpc.admin-exposed/) (`http.grpc.admin-exposed`)
- [gRPC Decompresses Messages Past Its Limit](/rules/http.grpc.decompression-unlimited/) (`http.grpc.decompression-unlimited`)
- [gRPC Errors Give Away Internal Details](/rules/http.grpc.error-details/) (`http.grpc.error-details`)
- [gRPC Method Accepts a Made-up Token](/rules/http.grpc.fake-token-accepted/) (`http.grpc.fake-token-accepted`)
- [gRPC Authentication Bypassed Through a JSON Gateway](/rules/http.grpc.gateway-auth-bypass/) (`http.grpc.gateway-auth-bypass`)
- [gRPC Message Size Limit Raised](/rules/http.grpc.message-size-raised/) (`http.grpc.message-size-raised`)
- [gRPC Served Without TLS](/rules/http.grpc.plaintext/) (`http.grpc.plaintext`)
- [gRPC Server Reflection Enabled](/rules/http.grpc.reflection/) (`http.grpc.reflection`)
- [gRPC Methods That Skip Authentication](/rules/http.grpc.unauthenticated/) (`http.grpc.unauthenticated`)
- [gRPC Service Answers Without Credentials](/rules/http.grpc.unauthenticated-service/) (`http.grpc.unauthenticated-service`)
- [gRPC-Web Service Allows Any Origin](/rules/http.grpc.web-cors/) (`http.grpc.web-cors`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
