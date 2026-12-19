# ReDoS lab

Real regular expression engines and real framework CVEs, for validating
`inject.redos`. One backtracking pattern, `^(\w+\s?)*$`, is the `/search`
check in every runtime, so the engines can be compared on the same input;
the Node app adds the other shapes the check sends, each with a linear twin;
and thirteen CVEs are run on the vulnerable and fixed versions.

| Service | Port | What |
|---|---|---|
| node | 8421 | Express 4.21 on Node 22 (V8's Irregexp, on the event loop): `/signup?email=` (the OWASP Validation Regex Repository's email pattern), `/search?q=` and `POST /profile` (`^(\w+\s?)*$`), `/phone?number=` (`^(\d+[\s-]?)*$`), `/quote?text=` (`^"(?:\\.\|[^"])*"$`), and `-safe` twins with linear patterns |
| node-old | 8422 | Express 4.15.4, whose fresh 0.5.0 splits `If-None-Match` with `/ *, */` (CVE-2017-16119), on Node 8.11, which accepts headers up to 80 KB |
| fastapi | 8423 | FastAPI 0.109.0 with python-multipart 0.0.6: a sign-in form, whose `Content-Type` options python-multipart parses with a pattern that backtracks on an unclosed quoted value of backslashes (CVE-2024-24762); `/search` on Python's `re` |
| fastapi-fixed | 8424 | the same with python-multipart 0.0.7 |
| rails-31 | 8425 | Rails 7.0.4 on Ruby 3.1: `fresh_when` splits `If-None-Match` with `/\s*,\s*/` (CVE-2023-22795); `/search` on Onigmo |
| rails-32 | 8426 | the same on Ruby 3.2, whose regex engine memoizes (the advisory: not affected) |
| java | 8427 | `/search` on the JDK 21's `java.util.regex` |
| php | 8428 | `/search.php` on PHP 8.4's PCRE2, with production settings |
| go | 8429 | `/search` on Go's `regexp` (RE2) |
| rack-309 | 8430 | Rack 3.0.9 on Puma, Ruby 3.1 (`rack/`): a form, whose media type Rack splits with `/\s*[;,]\s*/` (CVE-2024-25126), and a canonical link from the request's URL, for which Rack 3.0 reads `Forwarded`, split with `/\s*;\s*/` (CVE-2024-26146) |
| rack-3091 | 8431 | the same with Rack 3.0.9.1 |
| rack-2263 | 8434 | Rack 2.2.6.3 with `Rack::Deflater` on Puma, Ruby 3.1 (`rack-deflater/`): `Accept-Encoding`'s quality values split with `/\s*,\s*/` (CVE-2023-27539) |
| rack-2264 | 8435 | the same with Rack 2.2.6.4 |
| rails-713 | 8438 | Rails 7.1.3 on Ruby 3.1 (the `rails/` app): its `Accept` parsing looks for `/\s*;\s*q="?/` (CVE-2024-26142) |
| rails-7131 | 8439 | the same with Rails 7.1.3.1 |
| rails-704 | 8436 | Rails 7.0.4 on Ruby 3.1 (`rails-domain/`): its session cookie set with `domain: :all`, written on every visit (the form's CSRF token); Rails matched the host, which `X-Forwarded-Host` sets, with `/[^.]*\.([^.]*\|..\...\|...\...)$/` to find the domain (CVE-2023-22792). Scanned at `--level dangerous` |
| rails-7041 | 8437 | the same with Rails 7.0.4.1 |
| rails-714 | 8416 | Rails 7.1.4 on Ruby 3.1 (`rails-api/`): an API behind token authentication, whose Authorization header Rails split with `/\s*[,;\t]\s*/` (CVE-2024-47887), logging at the info level, for which it filtered the query string with `/([^&;=]+)=([^&;=]+)/` (CVE-2024-41128) |
| rails-7141 | 8417 | the same with Rails 7.1.4.1 |
| bottle-3125 | 8412 | Bottle 0.13.2 on Python 3.12.5, its default server (`cookies/`): it reads a cookie, so Python's `http.cookies` parses the header, whose unquoting was quadratic over escaped backslashes (CVE-2024-7592) |
| bottle-3126 | 8413 | the same on Python 3.12.6 |
| tornado-641 | 8414 | Tornado 6.4.1 on Python 3.12.6 (`cookies/`): its own copy of the unquoting (CVE-2024-52804) |
| tornado-642 | 8415 | Tornado 6.4.2 |
| rack-226 | 8440 | Rack 2.2.6 with `Rack::Static` on Puma, Ruby 3.1 (`rack-static/`): a stylesheet whose `Range` Rack matches with `/(\d*)-(\d*)/` (CVE-2022-44570) |
| rack-2262 | 8441 | the same with Rack 2.2.6.2 |

## Running it

```sh
docker compose -f test/labs/redos/compose.yaml up -d --build
python3 test/labs/redos/probe.py "$(which yawast)"
docker compose -f test/labs/redos/compose.yaml down
```

`probe.py` scans each service at the intrusive level (`recon.root`,
`discovery.crawl`, `inject.redos`), one at a time, since the probes measure
response times, and lists each finding with the timings that showed the
growth. It exits non-zero when anything differs from
[expected.json](expected.json); `--write-expected` records a new baseline.

## What it showed

| service | found |
|---|---|
| node | `/signup`, `/search`, `/phone`, `/quote`, `POST /profile` (certain); none of the `-safe` twins |
| node-old | `If-None-Match` (firm): 4,000 spaces 45 ms, 8,000 162 ms, 16,000 645 ms; the control 7 ms |
| fastapi | `/search` (certain); `Content-Type` (certain): 32 backslashes 145 ms, 33 230 ms, 35 600 ms |
| fastapi-fixed | `/search` only |
| rails-31 | `/search` (certain); `If-None-Match` (firm): 8,000 spaces 82 ms, 16,000 332 ms, 32,000 1,346 ms |
| rails-32, java, php, go | nothing |
| rack-309 | `Content-Type` (firm): 4,000 spaces 53 ms, 8,000 218 ms, 16,000 820 ms; the control 1 ms. `Forwarded` (firm): `for=a`, 16,000 spaces, `x;` about 1.1 s |
| rack-2263 | `Accept-Encoding` (firm): 8,000 spaces 112 ms, 16,000 443 ms, 32,000 1,656 ms; the control 1 ms |
| rack-3091, rack-2264 | nothing |
| rails-713 | `/search` (certain); `Accept` (firm): 4,000 spaces 53 ms, 8,000 199 ms, 16,000 820 ms (answered 406) |
| rails-7131 | `/search` only |
| rails-704 | `X-Forwarded-Host` (firm, dangerous only): 8,000 letters then `..` 96 ms, 16,000 388 ms, 32,000 1,567 ms |
| rails-7041 | nothing |
| rails-714 | `Authorization` on `/api/items` (firm): `Token a`, 16,000 spaces, `x,` about 1 s; the query string of `/` (firm): letters without an `=`, then `&=x`, 49 ms at 4,000, 187 ms at 8,000, then Puma refuses it (414): the growth below its cap |
| rails-7141 | nothing |
| bottle-3125 | `Cookie` (firm): a quoted value of escaped backslashes, about 0.9 s at 32,000 characters |
| tornado-641 | `Cookie` (firm), the same |
| bottle-3126, tornado-642 | nothing |
| rack-226 | `Range` on `/assets/site.css` (firm): 8,000 digits 126 ms, 16,000 493 ms, 32,000 2,432 ms |
| rack-2262 | nothing (416) |

The Rack apps run on Puma: WEBrick's own header parsing takes quadratic
time over a long value, whatever Rack does. Rack's media type split slows
only when a `;` or `,` follows the spaces (Onigmo skips the search when
neither is there), so the `Content-Type` probe ends its run with `x;`.

`/phone` and `/quote` were missing from the results for a while: their
inputs' names (`number`, `text`) aren't ones the check takes for validated,
and only names, `@` and `://` were looked at. A number with separators
(`555-0100`) and a quoted value (`"hello"`) count now.

Tried, and not shown here: Koa's CVE-2025-25200 (2.15.3 with `app.proxy`,
X-Forwarded-Proto and X-Forwarded-Host split with `/\s*,\s*/`: the
growth is real, 8 ms at 4,000 spaces to 88 ms at 15,000, and 2.15.4 stays
flat, but Node refuses headers past 16 KB, so it never clears the mark a
finding needs); path-to-regexp's CVE-2024-45296 (Express 4.19.2,
a route with two parameters in one segment, `/flights/:from-:to`, sent
`a` and 8,000 `-a` then `/a`: 45 ms at Node's default 16 KB header limit,
and with the limit raised the same quadratic growth on 4.20.0, the fix, as
on 4.19.2, so the slowdown isn't the pattern the fix changed); Django's CVE-2023-36053 (a form's EmailField and
URLField with many domain labels didn't slow on 4.2.2), and negotiator's
CVE-2016-10539 (Express's `acceptsLanguages()` and compression, before and
after 0.6.1, didn't slow with a run of spaces).

- Exponential patterns double (or, for the quoted string's two ways of
  reading a backslash, grow about 1.6 times) with each character: on Node,
  `^(\w+\s?)*$` takes 60 ms for 24 letters and an `!`, and 500 ms for 27.
  Python and Ruby 3.1 are slower still (Python passes 450 ms at 24). The
  check stops lengthening the input at about 300 ms over the control, so no
  parameter's probe took more than about 700 ms. The header's stops at
  500 ms, but doubling the run can pass it: Rails took 1.3 s for 32,000
  spaces.
- **Java 21 resists these patterns.** Since JDK 9, `java.util.regex`
  remembers the positions where a repeated group already failed, so
  `^(\w+\s?)*$`, `^(a+)+$`, the email pattern, and the others here run in
  under a millisecond; only patterns like `(.*?,){11}P` still slow it down
  (polynomially). It isn't immune, but the check's inputs don't find it.
- **Ruby 3.2 memoizes** (as the Rails advisory says): neither `/search` nor
  `If-None-Match` slows it.
- **PHP gives up**: PCRE2 stops at `pcre.backtrack_limit` and `preg_match`
  returns false (the page says "error") within a few milliseconds.
- **Go doesn't backtrack**: RE2 runs in linear time.
- The header bugs are quadratic, not exponential: each doubling of the run
  of spaces makes the response four times slower. The spaces must sit
  between two other characters (`x`, spaces, `x,`): servers strip them from
  the ends of a header value. Node 8.14 and later cap headers at 8 KB (a
  2018 security fix), and 8,000 spaces cost fresh 0.5.0 about 25 ms there
  (measured on Node 8.17): too little to tell from a slow network. The lab
  uses Node 8.11, which accepts 80 KB, as deployed when the CVE was
  published.
