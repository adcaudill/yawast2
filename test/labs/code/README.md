# Server-side code injection

The same pages in five languages, each passing input to the language's own
eval:

| Page | Code | Shows |
|---|---|---|
| `/calc?expr=` | the whole value (a calculator) | the result |
| `/greet?name=` | a single-quoted string literal | the result |
| `/label?name=` | a double-quoted string literal | the result |
| `/errors?name=` | a single-quoted string literal | only the error's message |
| `/blind?name=` | a single-quoted string literal | a generic error page (500) |
| `/silent?name=` | a single-quoted string literal | the same page either way |
| `/search?q=` | SQL injection (SQLite), not code: PHP and Python only | a 500 when the query breaks |
| `/safe?name=` | no eval | |

| Language | How | Port |
|---|---|---|
| PHP 8.3 | `eval()`, errors displayed as PHP ships | 8621 |
| Python 3.12 (Flask) | `eval()`, `exec()`, `str(e)` shown | 8622 |
| Ruby 3.4 (Sinatra, Puma) | `eval`, `e.message` shown | 8623 |
| Perl 5.40 (Mojolicious, prefork) | string `eval`, `$@` shown | 8624 |
| Node.js 22 (Express) | `eval()`, `vm.runInNewContext()`, Express's error page | 8625 |

    docker compose -f test/labs/code/compose.yaml up -d --build
    python3 test/labs/code/probe.py path/to/yawast

The probe scans at `--level intrusive` with `--time-delay 2s`.

What it showed:

- An expression that reverses a random string names the language: each
  one's form runs in that language alone (`strrev`, `[::-1]`, `.reverse`,
  `scalar(reverse(...))`, `Array.from(...).reverse()`).
- The real error messages: PHP wraps its message in HTML (`<b>Parse
  error</b> ... eval()'d code`), Python's `str(e)` ends `(<string>, line
  1)`, Ruby 3.4's starts `(eval at app.rb:13):1: syntax error found`,
  Perl's ends `at (eval 138) line 1`, and Node.js's stack names
  `evalmachine.<anonymous>` before the `SyntaxError`.
- A broken literal's control has to be valid in the language: `'a' ''` is
  two adjacent literals, which Python and Ruby join and PHP and Perl
  reject.
- Constructs that evaluate to an empty string run in one language each
  (each was sent to all five): an arrow function (`fn()=>''` in PHP,
  `()=>''` in JavaScript), a lambda (Python), `->(){''}` (Ruby), and
  `sub{''}->()` (Perl). With the page otherwise unchanged when they run, and
  changed with a stray `)` added, they find `/blind` without a delay, in
  Node.js too.
- Sleeps must not run in the languages tried after them: `'.sleep(2).'`
  runs in PHP and Perl, so PHP uses `usleep`, Perl the four-argument
  `select`, and Ruby `Kernel.sleep` (a bare `sleep(2)` is also MySQL's
  `SLEEP`; MySQL 8.4 answers `Kernel.sleep(2)` with "FUNCTION Kernel.sleep
  does not exist"). Node.js has no sleep that doesn't stop the whole server,
  so `/silent` isn't found there.
- `/search`'s SQL injection reacts to a quote like a broken literal, and to
  every language's construct the same way: not reported.
