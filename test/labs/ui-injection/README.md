# CSS injection, link manipulation, and form action hijacking

The same six pages in four template engines, each escaping HTML the way the
engine does by default, and checking URLs the usual way (http(s) or a path,
so `javascript:` is refused):

| Page | Input lands in |
|---|---|
| `/theme?accent=` | a `style` attribute |
| `/banner?bg=` | a `<style>` element |
| `/print?stylesheet=` | `<link rel="stylesheet" href>` |
| `/story?back=` | `<a href>` |
| `/signin?continue=` | the action of a form with a password field |
| `/handbook/?base=` | `<base href>`, above `<script src="js/handbook.js">` |

| Engine | Port |
|---|---|
| Jinja2 (Flask), autoescape | 8611 |
| EJS (Express), `<%= %>` | 8612 |
| Go html/template | 8613 |
| PHP, `htmlspecialchars` | 8614 |

    docker compose -f test/labs/ui-injection/compose.yaml up -d --build
    python3 test/labs/ui-injection/probe.py path/to/yawast

What it showed:

- HTML escaping stops none of these: a semicolon adds declarations to a
  style attribute, braces add rules to a style element (`</style>` can't
  close it, but nothing needs to), and a URL check that refuses
  `javascript:` still accepts `https://elsewhere` and `//elsewhere`.
- Go's html/template is the exception for CSS: it replaces values it can't
  vouch for in a style attribute or element with `ZgotmplZ`, so `/theme` and
  `/banner` are clean there. It filters URL schemes, not hosts, so the URL
  pages are found on it as on the others.
- `<base href>` moves every URL on the page without a scheme or host, so the
  handbook's relative script would load from the other host: cross-site
  scripting, not just link manipulation.
- A page that checks for http(s) or a path drops yawast's plain marker, so
  for a parameter whose value is a URL or a path, yawast also sends the
  marker as a path (`/marker`) to find where it lands.
