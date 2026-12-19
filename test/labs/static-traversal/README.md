# Static file traversal (validation only)

No services of its own: `validate.py` runs the generic
`http.static-traversal` against other labs' real releases, whichever are
up, each with its dedicated probe's CVE.

| Lab | Release | Expected climb form |
|---|---|---|
| apache-traversal | httpd 2.4.49 (CVE-2021-41773), 8903 | `encoded-dots`, from `/cgi-bin/` |
| apache-traversal | httpd 2.4.50 (CVE-2021-42013), 8908 | `double-encoded-dots` (`%%32%65`) |
| apache-traversal | 2.4.49 as shipped (8905), 2.4.51 (8907) | nothing |
| aiohttp | 3.9.1 (CVE-2024-23334), 9221 | `plain`, from `/static/` |
| uwsgi | 2.0.16 (CVE-2018-7490), 9751 | `encoded-slash`, from the root |
| node-traversal | Node.js 8.5.0 (CVE-2017-14849), 9341 | `detour` (`../../../../yw/../../../../../`) |
| nexus | 3.68.0 (CVE-2024-4956), 9231 | `encoded-slashes-first` |
| glassfish | 4.1 (CVE-2017-1000028), admin listener 9351 | `overlong-utf8-dots`, from `/theme/META-INF/` |
| jetty | 9.4.37 (CVE-2021-28164), 9721 | `webinf-encoded-dot` (`/%2e/WEB-INF/web.xml`, on Java) |
| jetty | 9.4.40 (CVE-2021-34429), 9722 | `webinf-unicode-dot` (`/%u002e/WEB-INF/web.xml`) |
| each lab's fixed release | | nothing |

Not found, and not expected to be: Apache's CGI builds (the climb runs a
program there; `apps.apache-traversal` reports it), Flink's CVE-2020-17519
(under its REST API's `/jobmanager/logs/`) and Grafana's CVE-2021-43798
(under `/public/plugins/<plugin id>/`), neither a directory the site's
pages load files from, and Gradio's CVE-2023-51449 (under an uploaded
file's `/file=` path): their dedicated probes know them.

```sh
docker compose -f test/labs/aiohttp/compose.yaml up -d   # and the others
python3 test/labs/static-traversal/validate.py
```
