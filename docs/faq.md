---
layout: doc
title: FAQ
permalink: /faq/
description: Common questions about yawast.
redirect_from:
  - /plugins/
---

### Is it safe to run against production?

At the default level (`safe`), yawast sends only harmless probes: injection into GET parameters, requests for known paths, and the like. `--level intrusive` adds probes that can change state or add load, such as POST form injection, time-based payloads, and login attempts. Those belong on staging. `--level dangerous` goes further, to checks that trigger a vulnerability to confirm it, and belongs only on test and lab systems you can afford to disrupt. `--rate` (20 requests a second by default), `--max-time`, and `--max-pages` keep any scan polite. Whatever the level, only scan systems you're authorized to test.

### Does yawast send data anywhere?

There is no telemetry. yawast talks to the target and your DNS resolvers. A few checks contact other services on the target's behalf, as a browser or mail server would: certificate revocation (the CA's OCSP and CRL servers), issuer certificates missing from a chain (from the URLs in the certificate), and a domain's MTA-STS policy. Version and vulnerability data are embedded in the binary. `--versions latest` and `--retire latest` download fresh copies instead.

### Can I use yawast commercially?

This question can mean two things.

*Can I use yawast as part of paid work?* Absolutely. That's what it's for: making professionals more productive, so they can spend more of their time on manual testing.

*Can I integrate yawast into a commercial product?* yawast is [MIT licensed]({{ site.github }}/blob/main/LICENSE). It also embeds third-party data (listed in [THIRD_PARTY.md]({{ site.github }}/blob/main/THIRD_PARTY.md)) and uses libraries under their own open-source licenses. Review those, and consult an attorney if you need to, before integrating it into a product.

### What happened to plugins?

yawast-ng had a Python plugin system. yawast is a compiled binary, so new checks are built in, and checks that request paths and match responses are defined in data files that need no code. If there's a check you want, [open an issue]({{ site.github }}/issues/new).

### Why does yawast mail say port 25 is blocked?

Many networks block outbound connections to port 25 to stop spam, including most cloud providers and home ISPs. When it's blocked, yawast still checks the domain's DNS policies (SPF, DMARC, DKIM, MTA-STS, DANE) and says the mail servers couldn't be reached. Run it from a network that allows port 25 to check the servers too.

### What does the name mean?

The project began in 2013 as "Yet Another Web Application Security Tool". As it grew more serious, the name became a recursive acronym: "YAWAST Antecedent Web Application Security Toolkit". It's meant to be the first step of a test, before the serious manual work, giving the tester enough information to get going quickly.

### How is yawast related to YAWAST and yawast-ng?

YAWAST was developed in Ruby from 2013, and rewritten in Python in 2019. It was relaunched as yawast-ng in 2025. yawast 0.14 is the next generation: a rewrite in Go, built for automation, which continues yawast-ng's version numbers and history. The [changelog](/changelog/) covers all of it, and the [blog](/blog/) has the posts from along the way. The repository is named `yawast2` to keep it apart from the earlier code.

### Does yawast run on Windows?

Yes. Windows builds (amd64 and arm64) are on every release, as are macOS and Linux builds.

### How do I report a bug or ask for a feature?

[Open an issue on GitHub]({{ site.github }}/issues/new). For a security issue in yawast itself, use GitHub's [private vulnerability reporting]({{ site.github }}/security/advisories/new) instead.
