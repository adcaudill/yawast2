---
impact: >-
  Anyone can slow the server down or stop it with a few small requests: each
  one keeps a worker matching a regular expression for seconds, minutes, or
  longer as the input grows by a few characters. On Node.js, where the match
  runs on the only thread, the whole site stops answering until it ends.
---
A regular expression on the server backtracks over the input. Patterns with
a repeated group that can match the same text in more than one way, such as
`^(\w+\s?)*$` or `^([a-zA-Z0-9]+[-.]?)*@`, try every way of splitting a long
run of letters when the text after it doesn't match, so each character more
doubles the time. yawast sends such runs (`aaaa…!`), a little longer each
time, stopping once a response is a few hundred milliseconds slower than a
same-length control. It reports only when the time grows with the length as
backtracking does, the control stays fast, and the slowest input is slow
again when repeated. The `timings` in the evidence show the growth.

For headers, yawast tests two framework bugs: a form's `Content-Type` with
a quoted option of backslashes (python-multipart before 0.0.7 under FastAPI
and Starlette, CVE-2024-24762), and `If-None-Match` with a long run of spaces,
which `split(/\s*,\s*/)` takes quadratic time over (Rails before 7.0.4.1 on
Ruby before 3.2, CVE-2023-22795; Express before 4.15.5, CVE-2017-16119).

## How to fix it

Write the pattern so each character can be matched only one way:

```javascript
/^(\w+\s?)*$/          // backtracks: "aaaa" can be split into words many ways
/^\w+(?:\s\w+)*$/      // doesn't: a space must come between words
```

Check the length before matching, and validate with a library's
well-tested function where one exists. Where patterns come from many
places, use an engine that runs in linear time: RE2 (Go's `regexp`,
`re2` for Python, `re2js`), Rust's `regex`, or .NET's
`RegexOptions.NonBacktracking`; or set a match timeout (.NET's
`matchTimeout`, Ruby's `Regexp.timeout`). Ruby 3.2 and later memoize most
patterns, and Java's engine resists most nested quantifiers, but neither is
immune.

For the framework bugs, update python-multipart to 0.0.7 or later (FastAPI
0.109.1), Rails to 7.0.4.1 or later (or Ruby to 3.2), and Express to 4.15.5 or
later.
