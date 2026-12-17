---
layout: doc
title: "MCP Server Doesn't Say How to Authenticate"
permalink: /rules/http.mcp.auth-metadata-missing/
section: reference
rule: http.mcp.auth-metadata-missing
description: "A Model Context Protocol server refuses requests without credentials (401), but neither its WWW-Authenticate challenge nor a well-known URI offers protected resource metadata (RFC 9728), which the MCP authorization specification requires."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.mcp.auth-metadata-missing</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

A Model Context Protocol server refuses requests without credentials (401), but neither its WWW-Authenticate challenge nor a well-known URI offers protected resource metadata (RFC 9728), which the MCP authorization specification requires. Clients can't find the authorization server to sign in with, so users configure tokens by hand, often long-lived ones.

## How to fix it

Serve protected resource metadata at /.well-known/oauth-protected-resource (with the server's path), naming the authorization server, and answer 401 with WWW-Authenticate: Bearer resource_metadata="...".

## How yawast finds it

The [`http.mcp`](/checks/#http.mcp) check (MCP servers): Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests each: use without credentials or with a made-up token, sessions taken as authentication, Origin validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and definitions that change; makes the arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points. It runs at the safe level.

## References

- [MCP - Authorization Server Discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
- [RFC 9728 - OAuth 2.0 Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [MCP Server's Authentication Metadata Is Wrong](/rules/http.mcp.auth-metadata-invalid/) (`http.mcp.auth-metadata-invalid`)
- [MCP Tool Definitions Changed During the Scan](/rules/http.mcp.definitions-changed/) (`http.mcp.definitions-changed`)
- [MCP Server Accepts a Made-up Token](/rules/http.mcp.fake-token-accepted/) (`http.mcp.fake-token-accepted`)
- [MCP Server Accepts Headers That Contradict the Body](/rules/http.mcp.header-mismatch/) (`http.mcp.header-mismatch`)
- [Hidden Text in MCP Tool Descriptions](/rules/http.mcp.hidden-characters/) (`http.mcp.hidden-characters`)
- [MCP Server Doesn't Validate Origin](/rules/http.mcp.origin-not-validated/) (`http.mcp.origin-not-validated`)
- [Escape Sequences in What MCP Tools Return](/rules/http.mcp.output-escapes/) (`http.mcp.output-escapes`)
- [MCP Tool Argument Holding a Secret Mirrored in a Header](/rules/http.mcp.secret-in-header/) (`http.mcp.secret-in-header`)
- [MCP Session ID Taken as Authentication](/rules/http.mcp.session-as-auth/) (`http.mcp.session-as-auth`)
- [MCP Session Still Works After It Was Ended](/rules/http.mcp.session-not-terminated/) (`http.mcp.session-not-terminated`)
- [Predictable MCP Session IDs](/rules/http.mcp.session-predictable/) (`http.mcp.session-predictable`)
- [Instructions to the Model in MCP Tool Descriptions](/rules/http.mcp.tool-poisoning/) (`http.mcp.tool-poisoning`)
- [MCP Server Answers Without Credentials](/rules/http.mcp.unauthenticated/) (`http.mcp.unauthenticated`)
- [MCP Server Answers Without Credentials (Read-Only Tools)](/rules/http.mcp.unauthenticated-read-only/) (`http.mcp.unauthenticated-read-only`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
