---
layout: doc
title: "MCP Server Doesn't Validate Origin"
permalink: /rules/http.mcp.origin-not-validated/
section: reference
rule: http.mcp.origin-not-validated
description: "A Model Context Protocol server answered a request whose Origin header named another site."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.mcp.origin-not-validated</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/346.html">CWE-346</a></p>

## What it means

A Model Context Protocol server answered a request whose Origin header named another site. The specification says servers must refuse it (403): without the check, a page on any site can reach a server on the visitor's machine or network through DNS rebinding, and use its tools with whatever access the server has (and its credentials, if they come from cookies).

## How to fix it

Check the Origin header on every request and refuse (403) any origin the server doesn't expect; check the Host header too. The MCP SDKs offer this (in the Python SDK, TransportSecuritySettings with DNS rebinding protection); keep local servers bound to 127.0.0.1.

## How yawast finds it

The [`http.mcp`](/checks/#http.mcp) check (MCP servers): Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests each: use without credentials or with a made-up token, sessions taken as authentication, Origin validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in tool descriptions, escape sequences in what tools return, and definitions that change; makes the arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points. It runs at the safe level.

## References

- [MCP - Transports (Security Warning)](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

## Related findings

- [MCP Server's Authentication Metadata Is Wrong](/rules/http.mcp.auth-metadata-invalid/) (`http.mcp.auth-metadata-invalid`)
- [MCP Server Doesn't Say How to Authenticate](/rules/http.mcp.auth-metadata-missing/) (`http.mcp.auth-metadata-missing`)
- [MCP Tool Definitions Changed During the Scan](/rules/http.mcp.definitions-changed/) (`http.mcp.definitions-changed`)
- [MCP Server Accepts a Made-up Token](/rules/http.mcp.fake-token-accepted/) (`http.mcp.fake-token-accepted`)
- [MCP Server Accepts Headers That Contradict the Body](/rules/http.mcp.header-mismatch/) (`http.mcp.header-mismatch`)
- [Hidden Text in MCP Tool Descriptions](/rules/http.mcp.hidden-characters/) (`http.mcp.hidden-characters`)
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
