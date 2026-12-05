---
layout: doc
title: About
permalink: /about/
description: About the yawast project.
redirect_from:
  - /license/
---

yawast is a tool meant, put simply, to make security testing of web applications faster. It gives consistent results and useful output, from a steadily growing set of checks. It began as a way to make the first day of a penetration test more efficient, and it's now built just as much for the pipelines and agents that run security checks unattended.

It's built by pentesters, for pentesters, and for everyone who'd rather find these issues before someone else does.

### Maintainer

yawast is an open-source project, run by volunteers:

- [Adam Caudill](https://github.com/adcaudill), project maintainer

### License

yawast is released under the [MIT License]({{ site.github }}/blob/main/LICENSE). It embeds third-party data, used under their licenses and with permission, listed in [THIRD_PARTY.md]({{ site.github }}/blob/main/THIRD_PARTY.md).

### Special thanks

- [SecLists](https://github.com/danielmiessler/SecLists) and the [FuzzDB Project](https://github.com/fuzzdb-project): various lists are based on the resources these projects collected.
- [current_versions](https://github.com/adcaudill/current_versions), [Retire.js](https://retirejs.github.io/retire.js/), [iptoasn.com](https://iptoasn.com/), and Mozilla's CA program, for the data yawast embeds.
- August Detlefsen, whose [burp-suite-error-message-checks](https://github.com/augustd/burp-suite-error-message-checks) rules yawast uses, with permission, to recognize error messages.
