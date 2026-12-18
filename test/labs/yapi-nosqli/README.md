# YApi NoSQL injection lab

YApi for the generic `inject.nosqli`: before 1.12.0 its open API's token
lookups take a JSON body's object as a MongoDB query (QVD-2022-44046; no
CVE was assigned), so `{"$regex": "^a"}` reads projects' tokens a character
at a time (vulhub's `yapi/mongodb-inj`).

| Port | YApi | Expected |
|---|---|---|
| 10371 | 1.10.2 (vulhub's image, its example project) | `inject.nosqli` (firm) on `token` |
| 10372 | 1.12.0 (vulhub's recipe at v1.12.0, `fixed/`) | nothing |

```sh
docker compose -f test/labs/yapi-nosqli/compose.yaml up -d --build
python3 test/labs/yapi-nosqli/validate.py
docker compose -f test/labs/yapi-nosqli/compose.yaml down -v
```

One MongoDB holds a database per server; `initdb.js` (vulhub's, reading
its database from `YAPI_DB`) adds the example project. The fixed build
installs the locked packages from npm's registry, as the lock file's
mirror is gone.

`discovery.product-endpoints` recognizes YApi by its title and gives
`POST /api/interface/up` with a token. At `--level intrusive` (a JSON
POST), `inject.nosqli` sends `{"$ne": x}` and `{"$eq": x}` for the token:
1.10.2 answers `$ne` as a found token ("no such interface") and `$eq` as
the plain value ("please sign in"), twice; 1.12.0 answers all three alike.
