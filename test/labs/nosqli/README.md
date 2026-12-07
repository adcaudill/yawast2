# NoSQL injection lab

MongoDB 8.0 behind deliberately injectable applications on three common
stacks, for validating `inject.nosqli`: which stacks, query shapes, response
styles, and request locations it finds injection in, and which it doesn't.
xenon simulates two cases (`nosqli-catalog`, `nosqli-login`) for the
integration suite; this lab is the reference.

| App | Port | How input reaches the query |
|---|---|---|
| Express 4 (Node 22, mongodb 6) | 8701 | query strings and forms are parsed by qs (`name[$ne]=x` is `{name: {$ne: "x"}}`); JSON bodies pass objects through |
| Flask (Python 3.12, pymongo 4) | 8702 | query strings and forms are strings (not injectable as operators); JSON bodies pass objects through |
| PHP 8.3 (mongodb extension) | 8703 | `name[$ne]=x` is an array, which the driver sends as an operator |

## What's tested

Each app has `/<app>/<context>/<mode>`, linked from `/<app>/` (forms too, for
Express and the logins), and, for Express and Flask, a JSON API at
`/<app>/api/<context>/<mode>` described by `/<app>/openapi.json`.

| Context | Query |
|---|---|
| `find` | `items.find({name: input})` |
| `login` | `users.findOne({username: input, password: input})` |
| `where` | `items.find({$where: "this.name == '" + input + "'"})` |

| Mode | On success | On a database error |
|---|---|---|
| `error` | the rows | the error, HTML-escaped |
| `json` | the rows, as JSON | the error, in a JSON field |
| `generic` | the rows | 500, "An error occurred" |
| `blind` | "Thank you" | "Thank you" |
| `safe` | input cast to a string (and, for `$where`, only a word) | never reported |

## Running it

```sh
docker compose -f test/labs/nosqli/compose.yaml up -d --build
python3 test/labs/nosqli/probe.py "$(which yawast)"
docker compose -f test/labs/nosqli/compose.yaml down
```

`probe.py` scans each app on its own (crawl, OpenAPI, `inject.nosqli`,
`--level intrusive`), prints the matrix, and compares it with
`expected.json`. Letters: O an operator MongoDB named in its error, P
operator-dependent responses (`$ne` and `$eq`), J a JavaScript syntax error,
C a JavaScript condition, T a JavaScript delay, - not found. `--write-expected`
records a run as the expectation (then note why each `-` is one).

## Results

As of the check's creation (yawast 0.16.0 in development):

| endpoint | express | flask | php |
|---|---|---|---|
| find/error query | O | - | O |
| find/error body-form | O | n/a | n/a |
| api/find/error body-json | O | O | n/a |
| find/json query | O | - | O |
| find/json body-form | O | n/a | n/a |
| api/find/json body-json | O | O | n/a |
| find/generic query | P | - | P |
| find/generic body-form | P | n/a | n/a |
| api/find/generic body-json | P | P | n/a |
| find/blind query | - | - | - |
| find/blind body-form | - | n/a | n/a |
| api/find/blind body-json | - | - | n/a |
| find/safe query | - | - | - |
| find/safe body-form | - | n/a | n/a |
| api/find/safe body-json | - | - | n/a |
| login/error body-form | O | - | O |
| api/login/error body-json | O | O | n/a |
| login/json body-form | O | - | O |
| api/login/json body-json | O | O | n/a |
| login/generic body-form | P | - | P |
| api/login/generic body-json | P | P | n/a |
| login/blind body-form | - | - | - |
| api/login/blind body-json | - | - | n/a |
| login/safe body-form | - | - | - |
| api/login/safe body-json | - | - | n/a |
| where/error query | J | J | J |
| where/error body-form | J | n/a | n/a |
| api/where/error body-json | J | J | n/a |
| where/json query | J | J | J |
| where/json body-form | J | n/a | n/a |
| api/where/json body-json | J | J | n/a |
| where/generic query | C | C | C |
| where/generic body-form | C | n/a | n/a |
| api/where/generic body-json | C | C | n/a |
| where/blind query | T | T | T |
| where/blind body-form | T | n/a | n/a |
| api/where/blind body-json | T | T | n/a |
| where/safe query | - | - | - |
| where/safe body-form | - | n/a | n/a |
| api/where/safe body-json | - | - | n/a |

Every `safe` twin is clean.

- **Operator injection** is found in every location that delivers objects
  (Express and PHP query strings and forms, every JSON body): by MongoDB's
  error for an invented operator, or, with errors hidden, by `$ne` and `$eq`
  responses, including login bypass (the password field gets the same
  operator).
- **JavaScript (`$where`) injection** is found on every stack and location,
  by a syntax error, a true and a false condition, or a delay that runs once
  per query (a random guard variable: `$where` runs per document, and
  MongoDB keeps JavaScript globals between queries).
- **Flask's** query strings and forms are always strings: correctly not
  reported.
- **What's left**: operator injection behind a page that never changes
  (`blind`). MongoDB runs no JavaScript inside a field's condition, so
  there's no delay to measure; a catastrophic `$regex` would load the
  database, and isn't sent.
