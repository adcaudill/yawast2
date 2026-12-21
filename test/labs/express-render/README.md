# Express render options lab

An Express 4 app that renders its pages with the query string as their
data (`res.render(view, req.query)`, as many do to fill a template), for
the generic `inject.ssti`. Express hands the data to the engine as its
options too, so the query sets them.

| Port | Engines | Expected |
|---|---|---|
| 10764 | EJS 3.1.6, Pug 3.0.0 (pug-code-gen 3.0.1) | `inject.ssti` on `/ejs` (`settings[view options][outputFunctionName]`, CVE-2022-29078) and `/pug` (`pretty`, CVE-2021-21353) |
| 10765 | EJS 3.1.7, Pug 3.0.1 (pug-code-gen 3.0.2) | nothing (both options refused) |

```sh
docker compose -f test/labs/express-render/compose.yaml up -d --build
python3 test/labs/express-render/validate.py
docker compose -f test/labs/express-render/compose.yaml down
```

- **EJS** writes `outputFunctionName` into the compiled function as a
  variable's name; Express's query parser turns
  `settings[view options][outputFunctionName]` into the view's options.
  The check sends `x;__append(String(a*b));x`: 3.1.6 prints the product,
  3.1.7 refuses a name that isn't an identifier.
- **Pug** writes `pretty` into a string in the compiled function, but only
  where a mixin is called inside an element (`pug_indent.push('...')`;
  elsewhere it's output as text), so the lab's template calls one. The
  flaw is in `pug-code-gen` (fixed in 3.0.2), pinned beside Pug: npm
  otherwise installs the fixed one under Pug 3.0.0.

The check gives each page with query-string inputs (one per path) each
option, set to code printing a product of two random numbers, and
reports the product shown where the page without the option doesn't
have it. The code only multiplies.
