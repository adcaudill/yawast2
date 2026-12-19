# GraphQL lab

GraphQL servers with their defaults and the usual changes to them, for
validating `http.graphql`'s configuration checks: field suggestions, IDEs,
batching, and mutations accepted cross-site (CSRF). Every service has the
same schema ([schema.graphql](schema.graphql)): queries `user`, `users`,
`me`, and `product`, and mutations `updateEmail` and `login`, with in-memory
resolvers that change nothing.

| Service | Port | What |
|---|---|---|
| apollo | 8441 | Apollo Server 5, `NODE_ENV=production`: introspection off, CSRF prevention on, no batching, the production landing page |
| apollo-hardened | 8442 | the same with `hideSchemaDetailsFromClientErrors: true` |
| apollo-dev | 8443 | Apollo Server 5, development: introspection, Apollo Sandbox, `allowBatchedHttpRequests: true`, `csrfPrevention: false` |
| yoga | 8444 | GraphQL Yoga 5, defaults (GraphiQL at `/graphql`) |
| yoga-csrf | 8448 | the same with `useCSRFPrevention` |
| express-graphql | 8445 | express-graphql 0.12 with `graphiql: true`, as its README shows |
| django | 8446 | graphene-django 3: `/graphql` with GraphiQL, wrapped in `csrf_exempt` (as its documentation shows for API clients), and the batch view at `/graphql/batch` |
| django-protected | 8449 | the same, `/graphql` without `csrf_exempt` |
| strawberry | 8447 | Strawberry on FastAPI, defaults (GraphiQL) |

## Running it

```sh
docker compose -f test/labs/graphql/compose.yaml up -d --build
python3 test/labs/graphql/probe.py "$(which yawast)"
docker compose -f test/labs/graphql/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `discovery.crawl`,
`http.graphql`) and lists the GraphQL findings, with the IDE, the suggested
names, and the request forms a mutation ran from. It exits non-zero when
anything differs from [expected.json](expected.json); `--write-expected`
records a new baseline.

## What it showed

| service | introspection | suggestions | IDE | batching | CSRF |
|---|---|---|---|---|---|
| apollo | off | **yes** (`me, product, user, users`) | – | – | – |
| apollo-hardened | off | – | – | – | – |
| apollo-dev | on | (not reported) | **Apollo Sandbox** | **yes** | – |
| yoga | on | (not reported) | **GraphiQL** | – | **form post** |
| yoga-csrf | on | (not reported) | **GraphiQL** | – | – |
| express-graphql | on | (not reported) | **GraphiQL** | – | **form post** |
| django | on | (not reported) | **GraphiQL** | **yes** (`/graphql/batch`) | **form post, multipart** |
| django-protected | on | (not reported) | **GraphiQL** | **yes** (`/graphql/batch`) | – |
| strawberry | on | (not reported) | **GraphiQL** | – | – |

- **No server limits query depth by default**: `http.graphql.no-depth-limit`
  (a query nested 13 levels answered) is reported on apollo-dev, yoga,
  yoga-csrf, express-graphql, django and strawberry. The check nests an
  introspection query, so it runs only where introspection is on (not
  apollo or apollo-hardened); django-protected's `/graphql` refuses the
  POST without a CSRF token.
- **Every server suggests field names** unless told not to: Apollo Server 5
  does so in production, with introspection off, unless
  `hideSchemaDetailsFromClientErrors` is set. With introspection on the
  schema is public anyway, so suggestions aren't reported there.
- **GraphQL Yoga 5 runs operations from form posts by default**
  (`application/x-www-form-urlencoded`), mutations included, so any page a
  signed-in user visits can run them if the API reads a cookie. Its
  `useCSRFPrevention` plugin stops it. express-graphql does the same, and so
  does graphene-django once wrapped in `csrf_exempt` (multipart too). Apollo
  Server blocks every simple request (its CSRF prevention, on by default;
  with it off, it still only reads JSON), and Strawberry only reads JSON. No
  server runs a mutation from GET.
- express-graphql and graphene-django answer a request that accepts
  `text/html` with GraphiQL. express-graphql runs a POSTed operation first
  and shows its result there, so even a plain HTML form runs a mutation;
  graphene-django doesn't run it at all. A page's `fetch()` can send
  `Accept: application/json` without a preflight, which both run, so the
  probe does.
- Every server answers 100 aliases in one operation; none limits them by
  default. Batching is off by default everywhere but must be turned on in
  Apollo (`allowBatchedHttpRequests`) or graphene-django (`batch=True`).
- Apollo Server's production landing page isn't an IDE (it links to Apollo
  Studio); development mode embeds Apollo Sandbox.
- Django's CSRF middleware also refuses yawast's JSON queries, so
  django-protected's `/graphql` isn't found as an endpoint; its GraphiQL
  page is still found, as the IDE check asks the usual GraphQL paths for
  HTML whether or not an endpoint was found.
