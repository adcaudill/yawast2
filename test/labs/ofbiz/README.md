# Apache OFBiz lab

Apache OFBiz from [vulhub](https://github.com/vulhub/vulhub)'s images, for
`apps.ofbiz`: what Metasploit's `apache_ofbiz_deserialization` chains.

- CVE-2020-9496 (before 17.12.04): `/webtools/control/xmlrpc` takes
  requests without credentials and deserializes the Java objects they
  carry.
- CVE-2023-51467 (before 18.12.11): an empty `USERNAME`, any `PASSWORD`, and
  `requirePasswordChange=Y` pass the login check.
- CVE-2023-49070 (18.12.09 and earlier): XML-RPC, behind the login check
  the bypass passes.

| Port | OFBiz | Expected |
|---|---|---|
| 9791 | 17.12.01 | `app.ofbiz.cve-2020-9496` (`ping` needs no login there, so the bypass shows nothing) |
| 9792 | 18.12.09 | `app.ofbiz.cve-2023-51467`, `app.ofbiz.cve-2023-49070` |
| 9793 | 18.12.10 | `app.ofbiz.cve-2023-51467` (XML-RPC is gone) |
| 9794 | 18.12.14 | nothing |
| 9790 | interactsh-server (API), answering `*.oast.lab` for the OFBiz containers | token `lab-only-oob-token` |

XML-RPC findings are certain with `--oob` (the server looked up the host a
URLDNS object names) and firm without (XML-RPC answered a call carrying a
serialized `java.lang.Integer`). The bypass is always certain (`ping`
answers the login page without the parameters, `PONG` with them).

```sh
docker compose -f test/labs/ofbiz/compose.yaml up -d   # a few minutes to start
yawast scan https://127.0.0.1:9792/ --oob http://127.0.0.1:9790 --oob-domain oast.lab --oob-token lab-only-oob-token
python3 test/labs/ofbiz/validate.py   # all four, with and without --oob
docker compose -f test/labs/ofbiz/compose.yaml down
```

The objects are harmless: a `java.lang.Integer`, and URLDNS, a `HashMap`
holding a `java.net.URL`, only JDK classes, whose deserialization looks up
the URL's host and does nothing else. No gadget chain is sent. The images
are amd64, and the 18.12 releases show only their line ("Release 18.12"),
so the version doesn't rule out a fixed 18.12 release.
