# Escaping, as it's commonly misused

Each page reflects `q` in one context, escaped with a real function the
way it's often (mis)used. It's the lab for the character-survival probe:
`inject.xss` first learns, in one request, what each special character
becomes where the value lands, then sends only the payloads that can work
there.

| App | Page | Escaping | Context | Exploitable |
|---|---|---|---|---|
| php (8651) | `/attr-sq.php` | `htmlspecialchars($q, ENT_COMPAT)` (no `'`) | single-quoted attribute | yes |
| | `/onclick.php` | `htmlspecialchars($q, ENT_QUOTES)` | a string in `onclick` | yes: the browser decodes `&#039;` before running the handler |
| | `/js-quote.php` | quotes and `<>` escaped, backslashes not | a script string | yes: `\'` becomes `\\'` |
| | `/js-addslashes.php` | `addslashes` | a script string | yes: `</script>` |
| | `/js-json.php` | `json_encode` with `JSON_HEX_*` | a script | no |
| | `/onclick-json.php` | `json_encode` with `JSON_HEX_*`, then `htmlspecialchars` | `onclick` | no |
| | `/strip-tags.php` | `strip_tags` | text | no |
| | `/strip-tags-attr.php` | `strip_tags` | a double-quoted attribute | yes |
| | `/safe.php` | `htmlspecialchars` (PHP 8.1+ defaults) | text and an attribute | no |
| flask (8652) | `/onclick` | Jinja2 autoescape | `onclick` | yes (`&#39;`) |
| | `/attr`, `/script`, `/tojson` | Jinja2 autoescape, `tojson` | attribute, script string, script | no |
| express (8653) | `/onclick` | EJS `<%= %>` | `onclick` | yes (`&#39;`) |
| | `/unquoted` | EJS `<%= %>` | an unquoted attribute | yes: a space starts a new attribute |
| | `/attr` | EJS `<%= %>` | a quoted attribute | no |

    docker compose -f test/labs/escaping/compose.yaml up -d --build
    python3 test/labs/escaping/probe.py path/to/yawast

## What it showed

Compared with the release before the probe (both scanning all three apps
with `recon.root,discovery.crawl,inject.xss`):

| | Before | With the probe |
|---|---|---|
| Exploitable pages found | 7 | 8: also `/js-quote.php`, by the backslash |
| False positives | 1: `/onclick-json.php` | 0 |
| Requests (php, flask, express) | 42, 24, 19 | 31, 16, 15 |

- The earlier check sent a handler payload that assumed the value wasn't
  inside a string, and counted it as working when it came back: inside a
  correctly escaped string, it doesn't. It now reads the string's quote
  from the code before the value, and needs that quote to come back raw or
  as a character reference.
- A page that encodes for HTML costs one request: the probe shows `<`, `>`,
  and the quotes encoded, and no payload is sent.
