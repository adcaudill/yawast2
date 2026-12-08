# Deserialization lab

Applications that deserialize what a client sends, for validating
`inject.deserialization` (shown to deserialize client input) and
`inject.deserialization.input` (a serialized object found in a cookie or
parameter, nothing shown). Six are small apps of our own, one per runtime,
each with a safe twin under `/safe/`. Six are open-source applications as
[vulhub](https://github.com/vulhub/vulhub) packages them, to check that the
detection works on code it wasn't written against.

| Service | Port | What |
|---|---|---|
| python-pickle | 8850 | Flask, `pickle.loads` of the `prefs` cookie; `/safe/`: itsdangerous-signed |
| php-unserialize | 8851 | PHP 8, `unserialize` of the `cart` cookie; `/safe/`: JSON and an HMAC |
| java-ois | 8852 | a servlet on Tomcat 9, `ObjectInputStream` of the `profile` cookie and a hidden `state` field (POST) |
| ruby-marshal | 8853 | Sinatra 4.1, `Marshal.load` of the `prefs` cookie |
| node-serialize | 8854 | Express, node-serialize 0.0.4 of the `profile` cookie; `/safe/`: `JSON.parse` |
| dotnet | 8855 | ASP.NET Core 8: BinaryFormatter of the `state` cookie (`/`), Json.NET `TypeNameHandling.All` of the `cart` cookie (`/json`) |
| vulhub-unpickle | 8856 | vulhub `python/unpickle`: Flask, `pickle.loads` of a `user` cookie it never sets |
| fastjson-1224 | 8857 | vulhub `fastjson/1.2.24-rce`: a JSON body, autoType on |
| fastjson-1245 | 8858 | vulhub `fastjson/1.2.47-rce` (fastjson 1.2.45): autoType off, bypassable |
| jackson-288 | 8859 | vulhub `jackson/CVE-2017-7525`: Spring with Jackson 2.8.8, default typing on |
| shiro-124 | 8860 | vulhub `shiro/CVE-2016-4437`: Shiro 1.2.4, rememberMe with the default key |
| xstream-1415 | 8861 | vulhub `xstream/CVE-2021-21351`: XStream 1.4.15 reading an XML body |

The vulhub images are amd64 only; on ARM they run under emulation (slower
to start).

## Running it

```sh
docker compose -f test/labs/deserialization/compose.yaml up -d --build
python3 test/labs/deserialization/probe.py "$(which yawast)"
docker compose -f test/labs/deserialization/compose.yaml down
```

`probe.py` scans each service at `--level intrusive` (request bodies are
POSTs) as a tester would, and compares the findings with
[expected.json](expected.json):

- our apps from their home pages;
- vulhub's unpickle app with its cookie given (`--cookie user=...`), once
  with a name the page shows and once with one it doesn't (blind);
- the API apps with an OpenAPI description of their request bodies
  ([openapi/](openapi/)): nothing on their pages leads to them;
- Shiro as it is.

## What it showed

| service | found | how |
|---|---|---|
| python-pickle | confirmed (certain) | a pickled `getattr(str, "upper")(marker)` in place of a string the page shows: the page shows the marker in capitals |
| php-unserialize | confirmed (certain) | a string in the object changed to a random one as long: shown |
| java-ois (cookie and form field) | confirmed (certain) | the same; renaming `lab.Profile` gives a `ClassNotFoundException` naming the new name (added to the evidence) |
| ruby-marshal | confirmed (certain) | a changed string, shown |
| node-serialize | confirmed (certain) | `_$$ND_FUNC$$_function(){return 'yw'+(a+b)}()` in place of a string: the page shows the sum |
| dotnet, BinaryFormatter | confirmed (certain) | a changed string, shown |
| dotnet, Json.NET | confirmed (firm) | renaming the `$type` fails (500) where the same change to a value doesn't, twice; the error is generic, and an allowlist would refuse the name too |
| vulhub-unpickle (shown, blind) | confirmed (certain) | shown: `str.upper`; blind: pickled `time.sleep(n)` before the object delays the response by n, twice (intrusive) |
| fastjson-1224 | confirmed (certain) | `{"@type":"java.util.zip.CRC32"}` in a field is created (the page shows `java.util.zip.CRC32@...`), where a random type isn't |
| fastjson-1245 | confirmed (certain) | `java.util.zip.Adler32` alone is refused ("autoType is not support"), and created after `{"@type":"java.lang.Class","val":...}`, while CRC32 is still refused: the 1.2.47 bypass |
| jackson-288 | confirmed (certain) | `["yw.<random>", {}]` in a field: "Could not resolve type id 'yw.<random>'" |
| shiro-124 | confirmed (certain) | a random rememberMe gets `rememberMe=deleteMe`; an empty `SimplePrincipalCollection` encrypted with `kPH+bIxk5D2deZiIxcaaaA==` doesn't, twice |
| xstream-1415 | confirmed (firm) | renaming the root class fails (500), the same change to a text value doesn't, twice; the error is generic |

The safe twins give nothing.

- Nothing yawast sends does anything on the server: the code that runs
  computes a marker or waits, the classes fastjson creates are
  `java.util.zip.CRC32`, `Adler32`, `Random`, and the like, and Shiro's
  object is an empty principal collection.
- fastjson's class cache lasts as long as the process: the class yawast
  shows the bypass with stays in it, and the next scan uses the next of
  eight. Restart `fastjson-1245` (`docker compose restart fastjson-1245`)
  to start over; when all eight are cached, the check says so in a note.
- XStream's and Json.NET's errors here don't name the type, so those are
  firm: an allowlist of types would refuse a random name as well.
- vulhub's `fastjson/1.2.47-rce` image is fastjson 1.2.45; the bypass is
  the same.
