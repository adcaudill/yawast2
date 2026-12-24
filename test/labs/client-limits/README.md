# Limits only the client has

Forms and an API whose limits the browser keeps to, each with a server that
takes whatever it's sent and one that checks, for `discovery.form-limits`
(what the page accepts) and `logic.client-limits` (what the server does).

| Site | Port | |
|---|---|---|
| `node-vulnerable`, `node-safe` | 9621, 9622 | Express, with the validation libraries as published |
| `dotnet-vulnerable`, `dotnet-safe` | 9623, 9624 | ASP.NET Core MVC; the vulnerable action doesn't look at `ModelState.IsValid` |

| Page | Where the limits are | How the safe server refuses |
|---|---|---|
| `/bookings/new` | jQuery Validation's rules, in script alone | the form again, with what was typed and why |
| `/events/new` | Parsley's data attributes | brings the values within the limits |
| `/shop/lamp` | HTML, and a hidden price | a message shown once, on the cart |
| `/profile/edit` | HTML, and a read-only field | keeps the record as it was |
| `/rate` | a script that sends JSON | 400 |
| `/api/rooms` | the API's description | 200, with `success: false` and the input sent back |
| `/Orders/Create` | ASP.NET's `data-val` attributes | the form again |

```sh
docker compose -f test/labs/client-limits/compose.yaml up -d --build
python3 test/labs/client-limits/validate.py ./yawast   # about half a minute; needs Chrome
docker compose -f test/labs/client-limits/compose.yaml down -v
```

`validate.py` compares the findings with those expected, and checks that the
profile was put back.

## Results

Every limit is found on the vulnerable sites (18 findings on Express, 3 on
ASP.NET Core), and none on the safe ones. What the lab found and fixed:

- **A basket that came to the value by itself.** Two additions of three
  showed 6, just as the test of a limit of five looked for 6. The value has
  to be new since the submission before.
- **A visitor's basket was lost** between adding to it and reading it: the
  site's cookies weren't sent back without a signed-in session.
- **A record's own page** shows its number apart from its name; the page is
  now read whole when it shows no other record of the scan's.
