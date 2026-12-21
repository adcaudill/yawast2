# Oracle WebLogic lab

vulhub's WebLogic images for `apps.weblogic`. An interactsh-server
(`oast.lab`, token `lab-only-oob-token`, on 9420) is both servers' DNS,
for `--oob`.

| Port | WebLogic | Expected | With `--oob` |
|---|---|---|---|
| 9421 | 10.3.6.0 | `app.weblogic.cve-2020-14882` (certain), `app.weblogic.cve-2017-10271` (firm) | both certain |
| 9422 | 12.2.1.3 | `app.weblogic.cve-2020-14882` (certain); wls-wsat isn't deployed | the same |

There's no patched image for CVE-2020-14882 (Oracle's patches need a
support contract), so its negative case is the unit test's; 12.2.1.3 is
CVE-2017-10271's.

```sh
docker compose -f test/labs/weblogic/compose.yaml up -d
python3 test/labs/weblogic/validate.py
docker compose -f test/labs/weblogic/compose.yaml down
```

The images are amd64 and large, and WebLogic takes a few minutes to
start (longer emulated). CVE-2020-14882's probe asks for
`/console/css/%252e%252e%252fconsole.portal` (its answer sets a session
and redirects to the home page, not the login form), then for the home
page with that session: its title and Log Out link show the console
signed in. It reads the page only. CVE-2017-10271's sends wls-wsat a
WorkContext whose XMLDecoder calls `InetAddress.getByName`: first for a
`.invalid` host (a SOAP fault that doesn't name the patch's "invalid
element" is firm), then, with `--oob`, the out-of-band host.

The generic `inject.ssrf` finds CVE-2014-4210 on 10.3.6, started at UDDI
Explorer's search (`uddiexplorer/SearchPublicRegistries.jsp?...&operator=...`):
firm without `--oob` (WebLogic's SOAP client "could not connect over HTTP"
to a closed port on the loopback address), certain with it (the lookup).
12.2.1.3 has no UDDI Explorer. `validate.py` runs both.

With `--oob`, two more: **CVE-2020-14883** (past the console bypass, a
`handle` naming Spring's `FileSystemXmlApplicationContext` with a URL on
the out-of-band host: the console fetches it, on both releases; it's
sent on the request after the one that sets the session, as the portal
wants), and **CVE-2019-2725** (on 10.3.6, `_async/AsyncResponseService`
decodes the WorkContext with XMLDecoder; it describes
`new URL(...).openStream()`). Both fetch something that isn't a
configuration the server can use, so nothing more runs. The handle is
evaluated a dozen times per request (a timed sleep came out twelve times
over), so the probes use the fetch, not a delay; and `getByName` inside
the handle never reached the lab's DNS, where a URL fetch did.
