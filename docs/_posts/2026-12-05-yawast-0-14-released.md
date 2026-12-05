---
layout: post
title: "yawast 0.14: rewritten in Go, built for automation"
date: 2026-12-05 02:00:00 -0500
author: 'Adam Caudill'
description: yawast 0.14 is a ground-up rewrite in Go — one signed binary for websites, TLS, DNS, and mail, with structured output for CI and an MCP server for AI agents.
---

yawast 0.14 is out, and it's a new tool. Everything has been rewritten in Go, and it ships as a single static binary for macOS, Linux, and Windows. It picks up where yawast-ng left off: the same version numbers, the same history, and the same goal of making the first day of a security test faster.

What changed is who the tool is for. YAWAST started as a pentester's companion, run by hand at the start of an engagement. Today more security testing happens unattended, in CI pipelines and increasingly at the hands of AI agents. So yawast is built for automation first, while staying useful to the people at the keyboard.

### Built for pipelines

Results come out as JSON (with a versioned schema), streaming JSONL, or SARIF, which GitHub code scanning reads directly. Rule IDs are stable, every finding has a fingerprint that survives from run to run, and the exit codes are a contract: `--fail-on high` fails the build only when it matters. Facts about the target, such as the software it runs, are kept apart from findings, so an inventory never fails a build. The [CI guide](/ci/) has a complete GitHub Actions workflow.

### Built for agents

`yawast mcp` is a Model Context Protocol server. An agent like Claude can ask a narrow question ("is this parameter injectable?", "which algorithms does this certificate chain use?") and get an answer in a few requests, or run a full scan and dig through the evidence. You stay in control: `--allow-target` limits what agents may scan, `--max-level` caps how intrusive they may be, and settings such as the proxy and request rate stay yours. See [AI agents](/mcp/).

### Much more thorough

- **Injection testing** that confirms what it reports: SQL injection (error, boolean, and time-based), XSS, command injection, open redirects, and DOM-based XSS.
- **Modern applications**: client-rendered apps are loaded in headless Chrome, and the API calls they make are tested. Scans can sign in, including through script-driven sign-in pages.
- **TLS, rebuilt from scratch**: protocol and cipher suite enumeration with yawast's own ClientHellos, certificate validation against Mozilla's root store, and direct tests for Heartbleed, ROBOT, padding oracles, and more, for any TLS service, STARTTLS included.
- **Mail security** with the new `yawast mail`: SPF evaluated as receivers evaluate it (including the ten-lookup limit that quietly breaks many policies), DMARC, DKIM, MTA-STS, DANE, and each mail server's SMTP and TLS.
- **Smarter scanning**: yawast works out the target's technology stack and skips what can't apply, such as thousands of PHP guesses on an ASP.NET site.

### Getting it

```sh
brew install adcaudill/tap/yawast
```

There are also signed and notarized downloads on the [releases page]({{ site.github }}/releases/latest). The [changelog](/changelog/) has the full list of changes, and [Using yawast](/usage/) will get you scanning.

A few things didn't make the trip. The plugin system is gone: checks are built in, and simple ones are data. The HSTS preload lookup, which sent your target's name to a third-party service, is gone too. Port scanning may come back later.

If you run into problems or want a check that isn't there, [open an issue]({{ site.github }}/issues/new).
