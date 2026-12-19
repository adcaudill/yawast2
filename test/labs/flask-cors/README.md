# Flask-CORS lab

A small Flask API with Flask-CORS's defaults (`CORS(app)`), for `http.cors`.

| Port | Flask-CORS | Expected |
|---|---|---|
| 10651 | 4.0.1 (CVE-2024-6221) | `http.cors.private-network`; `http.cors.wildcard` (its default origins) |
| 10652 | 5.0.0 | `http.cors.wildcard` only |

```sh
docker compose -f test/labs/flask-cors/compose.yaml up -d --build
python3 test/labs/flask-cors/validate.py
docker compose -f test/labs/flask-cors/compose.yaml down
```

Browsers let a public web page send requests to a server on a private
network only when the server's answer to a preflight carrying
`Access-Control-Request-Private-Network: true` allows it. Flask-CORS
allowed it, by default, for any origin it allows: the check's preflight
from a made-up origin got `Access-Control-Allow-Private-Network: true` on
4.0.1. The advisory names 4.0.2 as the fix, but 4.0.2 made it an option
(`allow_private_network`) and still allows it by default (its default
options say `True`, and the preflight is allowed); 5.0.0 changed the
default to `False`, so the fixed side here is 5.0.0.
