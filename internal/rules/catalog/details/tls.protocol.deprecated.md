---
impact: >-
  Clients that negotiate TLS 1.0 or 1.1 use protocol versions with known
  weaknesses and without modern cipher suites, and the server's support for
  them may fail compliance requirements (PCI DSS requires their removal).
---
TLS 1.0 and 1.1 were deprecated by RFC 8996 in 2021, and current browsers no
longer support them. Every supported client speaks TLS 1.2 or 1.3.

## How to fix it

Allow only TLS 1.2 and 1.3:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

On load balancers and CDNs, choose a security policy with a TLS 1.2 minimum.
