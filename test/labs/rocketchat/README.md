# Rocket.Chat lab

Rocket.Chat, each with its own MongoDB replica set (vulhub's setup, on
WiredTiger: arm64 MongoDB has no mmapv1), for `apps.rocketchat`.

| Port | Rocket.Chat | Expected |
|---|---|---|
| 10837 | 3.12.1 (vulhub's image) | `app.rocketchat.cve-2021-22911` (firm) |
| 10838 | 3.13.3 (official image) | nothing |

```sh
docker compose -f test/labs/rocketchat/compose.yaml up -d   # a few minutes; no setup needed
python3 test/labs/rocketchat/validate.py
docker compose -f test/labs/rocketchat/compose.yaml down
```

`getPasswordPolicy` (through `method.callAnon`, no sign-in) looks a user
up by the reset token it's given. The check calls it with a random
string (the control: "Invalid user"), then with
`{"$regex": "^yw<random>"}`, which matches no token: 3.12.1 answers it as
it answers a string, so the operator reached the query; 3.13.3 answers
"Match error: Expected string, got object". No reset is requested and no
token is read (the lab has none to read), so the finding is firm.
