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

```sh
docker compose -f test/labs/oob/compose.yaml up -d --build
O='--oob http://127.0.0.1:9140 --oob-domain oast.lab --oob-token lab-only-oob-token --oob-wait 8s'
yawast scan http://127.0.0.1:9141/ $O --checks 'recon.*,discovery.crawl,inject.ssrf,inject.cmdi'
for x in xml safe/xml; do
  yawast scan http://127.0.0.1:9141/$x $O --level intrusive --method POST --content-type application/xml \
    --data '<?xml version="1.0"?><q>hi</q>' --checks 'recon.root,inject.xxe'
done
for p in 9142 9143; do yawast scan http://127.0.0.1:$p/ $O --checks 'recon.*,discovery.crawl,apps.log4shell'; done
docker compose -f test/labs/oob/compose.yaml down
```

(In zsh, `${=O}` for `$O`.) Expected:

| | finding | confidence | interactions |
|---|---|---|---|
| `/fetch` `url` | `inject.ssrf` | certain | DNS, HTTP |
| `/ping` `host` | `inject.cmdi` (a separator), `inject.ssrf` (host form: the server resolves the name it's given) | firm | DNS |
| `/xml` | `inject.xxe` (general entity) | certain | DNS, HTTP |
| 9142 `X-Api-Version` | `app.log4j.cve-2021-44228` | certain | DNS, LDAP |
| `/safe/*`, 9143 | nothing | | |

Notes:

- interactsh-server files an interaction only under an ID in its alphabets
  (xid's for the 20-character correlation ID, z-base-32's for the
  13-character nonce); other IDs register but never see a hit.
- Its LDAP listener (without `-ldap`) files a request by its DN, so the
  Log4Shell lookup carries the ID as the DN too.
- lxml can't stand in for the XXE target: libxml2 has no HTTP client from
  2.14 on, so it never fetches an `http://` entity. xml.sax (expat, through
  urllib) does; it doesn't load external parameter entities.
