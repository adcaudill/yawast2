# Expression language lab

Real expression language engines behind a deliberately injectable Spring
Boot 3.4 application (Java 21), for validating the expression language half
of `inject.ssti` (rule `inject.el`), and its template half where they meet.
xenon simulates SpEL (`el-spel`) for the integration suite; this lab is the
reference.

| Case | How the input is evaluated |
|---|---|
| `spel-expr` | Spring's `SpelExpressionParser.parseExpression(input).getValue()` |
| `spel-template` | `parseExpression("Hello " + input, new TemplateParserContext())`: `#{...}` evaluated |
| `jakarta-template` | Jakarta EL (Expressly 5): `"Hello " + input` as a value expression: `${...}` and `#{...}` evaluated |
| `ognl-expr` | OGNL 3.4 `Ognl.getValue(input, ...)`, with member access open, as older Struts configurations had it |
| `ognl-struts` | `%{...}` in the input evaluated as OGNL, as Struts 2's `TextParseUtil` does (the Struts layer is simulated; OGNL is real) |
| `mvel-expr` | MVEL 2.5 `MVEL.eval(input)` |
| `jexl-expr` | JEXL 3.4 `createExpression(input).evaluate(...)`, with its default (restricted) permissions |

| Mode | On success | On an exception |
|---|---|---|
| `error` | the result | the exception |
| `errors` | "Saved." (the result is used, not shown) | the exception |
| `generic` | the result | 500, "An error occurred" |
| `blind` | "Thank you." | "Thank you." |
| `safe` | the input, shown, never evaluated | |

## Running it

```sh
docker compose -f test/labs/el/compose.yaml up -d --build
python3 test/labs/el/probe.py "$(which yawast)"
docker compose -f test/labs/el/compose.yaml down
```

The first build downloads Maven dependencies (a few minutes). `probe.py`
scans `/el/` (crawl, `inject.ssti`, `--level intrusive`), prints the matrix,
and compares it with `expected.json`. Letters: S a template expression
evaluated (`inject.ssti`), V an expression evaluated (the whole value, or
`%{...}`), E the engine's parse exception for a broken expression and none
for a well-formed one, T a `Thread.sleep` delay (`inject.el`), - not found.

## Results

As of the check's creation (yawast 0.16.0 in development):

| case | error | errors | generic | blind | safe |
|---|---|---|---|---|---|
| spel-expr | V | E | V | T | - |
| spel-template | S | E | S | T | - |
| jakarta-template | S | E | S | T | - |
| ognl-expr | V | V | V | T | - |
| ognl-struts | V | E | V | T | - |
| mvel-expr | V | E | V | T | - |
| jexl-expr | V | E | V | - | - |

Every `safe` case is clean.

- Every engine is found when its result shows (as a template expression for
  `${...}` and `#{...}`, or as an evaluated whole value or `%{...}`), and
  when only its exceptions show.
- Blind, every engine but JEXL is found by a harmless `Thread.sleep`
  (SpEL's `T(java.lang.Thread)`, OGNL's `@java.lang.Thread@sleep(n L)` — a
  long, or OGNL picks `sleep(Duration)` — Jakarta EL's imported
  `Thread.sleep`, MVEL's `Thread.sleep`).
- **What's left**: JEXL blind. JEXL 3.3 and later block Java classes by
  default, so there's nothing to time; a JEXL engine opened up would be
  found like MVEL.
- `ognl-expr` in `errors` mode is found by evaluation: `7%{a*b}` is OGNL's
  `7 % {a*b}`, whose `NumberFormatException` holds the product.
