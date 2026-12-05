---
layout: doc
title: DNS
permalink: /dns/
description: Check a domain's DNS records, CAA, DNSSEC, zone transfers, subdomain takeover, and mail policies with yawast dns.
lede: "`yawast dns` runs the DNS checks against a domain, without scanning a website."
---

```sh
yawast dns example.com
yawast dns example.com --enable dns.srv,dns.subdomains --dns-server 9.9.9.9
```

## What it checks

- **Records.** The domain's addresses (with reverse DNS and network owner, from embedded IP-to-ASN data), and its TXT, MX, NS, and HTTPS records.
- **CAA.** Which certificate authorities may issue for the domain (RFC 8659, following CNAMEs).
- **DNSSEC.** Whether the domain is signed, with its keys.
- **Zone transfers.** Whether a name server sends the whole zone to anyone (AXFR).
- **Subdomain takeover.** CNAMEs pointing at deleted cloud resources (Azure, AWS, GitHub Pages, Heroku, Shopify, and more) or at unregistered domains, for the host and, with `dns.subdomains`, every subdomain found.
- **Mail policies.** MX records, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, and BIMI. These checks need only DNS. They also run in [`yawast mail`](/mail/), which adds the mail servers themselves.
- **Opt-in:** SRV records (`dns.srv`) and subdomain enumeration with yawast-ng's list of 2,354 names (`dns.subdomains`), with wildcard detection.

`yawast scan` runs the same DNS checks for the website's registrable domain. `yawast dns` checks the domain you give, so subdomains such as `news.example.com` can be checked on their own.
