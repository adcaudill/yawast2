# Out-of-band checks (interactsh)

A self-hosted [interactsh-server](https://github.com/projectdiscovery/interactsh)
for the lab domain `oast.lab`, and targets whose DNS is that server, so
nothing leaves the Docker network. yawast reads interactions from its API on
127.0.0.1:9140.

| Port | Target | |
|---|---|---|
| 9140 | interactsh-server (API, HTTP) | token `lab-only-oob-token` |
| 9141 | Flask app: `/fetch?url=` (fetches it), `/ping?host=` (`nslookup` in a shell), `POST /xml` (xml.sax with external entities) | vulnerable |
| 9141 | the same under `/safe/`: validated input, an argument list, entities off | not vulnerable |
| 9142 | [log4shell-vulnerable-app](https://github.com/christophetd/log4shell-vulnerable-app) (Log4j 2.14.1, logs `X-Api-Version`) | vulnerable |
| 9143 | the same with `LOG4J_FORMAT_MSG_NO_LOOKUPS=true` | not vulnerable |
| 9148 | Java search page interpolating `?q=` with Apache Commons Text 1.9 (`StringSubstitutor.createInterpolator()`) | vulnerable |
| 9149 | the same with Commons Text 1.10 | not vulnerable |
| 9155 | Flask and PyJWT: an RS256 session cookie whose `jku` names the site's key set; `/account` verifies with the key set the token's `jku` names (`PyJWKClient`), `/safe/account` with its own | vulnerable, safe |
| 9144 | Python: `/jinja`, `/mako`, `/tornado` (`?name=` in the template's source, rendered for an email nothing shows); `/safe/jinja` (a variable) | vulnerable, safe |
| 9145 | PHP: `/twig`, `/smarty` (Smarty 5); `/safe/twig` | vulnerable, safe |
| 9146 | Node.js: `/nunjucks`, `/ejs`, `/pug`; `/safe/nunjucks` | vulnerable, safe |
| 9147 | Ruby: `/erb`; `/safe/erb` | vulnerable, safe |
| 9156 | a help desk ([desk/app.py](desk/app.py)): `/ticket`, `/report`, `/profile`; what they store shows only on internal pages (`http://desk:8001`, not published), which the `staff` container's Chromium opens in turn | vulnerable; `/report` safe |
| 9150-9154 | test/labs/code's pages in PHP, Python, Ruby, Perl, Node.js; `/silent?name=` evaluates and shows nothing | vulnerable |

```sh
docker compose -f test/labs/oob/compose.yaml up -d --build
O='--oob http://127.0.0.1:9140 --oob-domain oast.lab --oob-token lab-only-oob-token --oob-wait 8s'
yawast scan http://127.0.0.1:9141/ $O --checks 'recon.*,discovery.crawl,inject.ssrf,inject.cmdi'
for x in xml safe/xml; do
  yawast scan http://127.0.0.1:9141/$x $O --level intrusive --method POST --content-type application/xml \
    --data '<?xml version="1.0"?><q>hi</q>' --checks 'recon.root,inject.xxe'
done
for p in 9142 9143; do yawast scan http://127.0.0.1:$p/ $O --checks 'recon.*,discovery.crawl,apps.log4shell'; done
for p in 9148 9149; do yawast scan http://127.0.0.1:$p/ $O --checks 'recon.*,discovery.crawl,apps.text4shell'; done
T=$(curl -s -o /dev/null -D - http://127.0.0.1:9155/ | sed -n 's/^[Ss]et-[Cc]ookie: auth=\([^;]*\).*/\1/p')
for p in account safe/account; do
  yawast scan http://127.0.0.1:9155/$p $O --cookie "auth=$T" --checks 'recon.*,discovery.crawl,http.jwt.forgery'; done
for u in 9150/silent 9151/silent 9152/silent 9153/silent 9154/silent; do
  yawast scan "http://127.0.0.1:$u?name=World" $O --checks 'recon.root,inject.code'; done
for u in 9144/jinja 9144/mako 9144/tornado 9145/twig 9145/smarty 9146/nunjucks 9146/ejs 9146/pug 9147/erb 9144/safe/jinja; do
  yawast scan "http://127.0.0.1:$u?name=Alice" $O --checks 'recon.root,inject.ssti'; done
yawast scan http://127.0.0.1:9156/ ${O% --oob-wait*} --oob-wait 40s --level dangerous --checks 'recon.root,discovery.crawl,inject.xss.stored,inject.xss.blind'
docker compose -f test/labs/oob/compose.yaml down
```

(In zsh, `${=O}` for `$O`.) Expected:

| | finding | confidence | interactions |
|---|---|---|---|
| `/fetch` `url` | `inject.ssrf` | certain | DNS, HTTP |
| `/ping` `host` | `inject.cmdi` (a separator), `inject.ssrf` (host form: the server resolves the name it's given) | firm | DNS |
| `/xml` | `inject.xxe` (general entity) | certain | DNS, HTTP |
| 9142 `X-Api-Version` | `app.log4j.cve-2021-44228` | certain | DNS, LDAP |
| 9148 `/search` `q` | `app.commons-text.cve-2022-42889` | certain | DNS, HTTP |
| 9155 `/account`, Cookie `auth` | `http.jwt.key-url-fetched` (`jku`) | certain | DNS, HTTP |
| 9150-9153 `/silent` `name` | `inject.code` (PHP, Python, Ruby, Perl; single-quoted string, out of band) | firm | DNS |
| 9154 `/silent` | nothing: Node.js's `vm.runInNewContext` has no `process`, so no lookup reaches DNS | | |
| 9144 `/jinja`, `/mako`, `/tornado`; 9145 `/twig`; 9146 `/nunjucks`, `/ejs`, `/pug`; 9147 `/erb` | `inject.ssti` (the engine named) | firm for a lookup, certain where the target connected (Twig fetches the URL) | DNS, or HTTP |
| 9145 `/smarty` | nothing: Smarty 5 refuses PHP functions in templates unless they're registered | | |
| 9156 `/ticket` `message` and `subject`, `/profile` `about`, the User-Agent header | `inject.xss.blind`, on `http://desk:8001/tickets`, `/people`, and `/log`, without their `?case=` (the subject has no room to name its page); the profile is "Gardener" again afterwards (`/state` on port 8001), also after Ctrl-C | certain | HTTP |
| 9156 `/report` | nothing: encoded | | |
| `/safe/*`, 9143, 9149 | nothing | | |

The crawl doesn't carry cookies the site sets, so the JWT scan is given the session the way a user would give theirs, with `--cookie`.

Notes:

- interactsh-server files an interaction only under an ID in its alphabets
  (xid's for the 20-character correlation ID, z-base-32's for the
  13-character nonce); other IDs register but never see a hit.
- Its LDAP listener (without `-ldap`) files a request by its DN, so the
  Log4Shell lookup carries the ID as the DN too.
- lxml can't stand in for the XXE target: libxml2 has no HTTP client from
  2.14 on, so it never fetches an `http://` entity. xml.sax (expat, through
  urllib) does; it doesn't load external parameter entities.

- Code injection's lookup must parse in one language only. PHP's
  `'.gethostbyname('host').'` is valid Perl too, and the Perl page was
  first named PHP. PHP's is now inside an arrow function, which Perl can't
  parse.
- Twig's `map` calls its function with the value and the key, and
  `gethostbyname` refuses a second argument before looking anything up.
  `file_get_contents` takes it (a flag) and fetches the host's URL.
