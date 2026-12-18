# PHP backdoor lab

For `apps.php-backdoor`: the backdoor pushed to php-src in March 2021,
which runs as PHP whatever follows "zerodium" in a `User-Agentt` header.

| Port | PHP | Expected |
|---|---|---|
| 9711 | 8.1.0-dev from the backdoored commit (vulhub's image) | `app.php.zerodium-backdoor` |
| 9712 | 8.1 (the official image, `expose_php` on) | nothing |

Both serve `index.php`, which prints "hello".

```sh
docker compose -f test/labs/php-backdoor/compose.yaml up -d
python3 test/labs/php-backdoor/validate.py
docker compose -f test/labs/php-backdoor/compose.yaml down
```

The check runs only where `X-Powered-By` names `PHP/8.1.0-dev`. Its code
echoes a random marker and a product, nothing else.
