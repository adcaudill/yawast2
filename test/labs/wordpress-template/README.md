# WordPress page template lab

WordPress from the official images, each site installed by a one-off
`wp-cli` container (`setup.sh`) with the Twenty Twelve theme active (it
has a `page-templates` directory) and one published page, for
`apps.wordpress-template` (CVE-2026-87902).

| Port | WordPress | Expected |
|---|---|---|
| 10935 | 7.1.1 | `app.wordpress.cve-2026-87902` |
| 10936 | 7.1.2 | nothing |

```sh
docker compose -f test/labs/wordpress-template/compose.yaml up -d
python3 test/labs/wordpress-template/validate.py
docker compose -f test/labs/wordpress-template/compose.yaml down -v
```

`get_page_template()` builds `page-{pagename}.php` from the request's
`pagename`, decoded, and looks for it in the theme. A pagename that
continues a theme directory starting with `page-` and climbs out
includes any PHP file the server can read (with PEAR's `pearcmd.php`,
code runs). WordPress's slug sanitizer keeps `%2f` and `%2e`, so the
traversal is encoded twice. The check finds a page through the REST API
(`?rest_route=/wp/v2/pages`) and asks for it with `pagename` climbing from
`page-templates` to core's `wp-links-opml.php`: 7.1.1 answers the page's
URL with the site's OPML, 7.1.2 with the page. That file only prints the
links list. A site whose themes have no `page-templates` directory isn't
reached by this request.
