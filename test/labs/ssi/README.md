# Server-side includes and edge side includes

One Flask application that reflects `q` unencoded on `/search` (and encoded
on `/safe`), reached directly and through three front ends that parse its
responses:

| Target | Parses | Port |
|---|---|---|
| direct | nothing | 8641 |
| apache: httpd 2.4, `AddOutputFilterByType INCLUDES text/html`, `IncludesNOEXEC`, proxying | SSI | 8642 |
| nginx: 1.27, `ssi on`, proxying | SSI | 8643 |
| varnish: 7.6, `beresp.do_esi = true` | ESI | 8644 |

    docker compose -f test/labs/ssi/compose.yaml up -d --build
    python3 test/labs/ssi/probe.py path/to/yawast

What it showed (each payload sent to every target first):

- `A<!--#set var="v" value="B" --><!--#echo var="v" -->` becomes `AB` behind
  both Apache and nginx. nginx's documented spacing, `<!--# set ... -->`,
  is an error to Apache; the unspaced form works on both.
- An unknown directive is answered with `[an error occurred while
  processing this directive]` (Apache) or `... the directive]` (nginx).
- `C<esi:remove>M</esi:remove>D` becomes `CD` behind Varnish, and
  `<!--esi X-->` becomes ` X`. Neither SSI server touches ESI, nor Varnish
  SSI.
- Directly, every payload is reflected as sent: the joined markers can only
  come from a front end processing them.
