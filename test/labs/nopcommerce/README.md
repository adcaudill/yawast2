# nopCommerce: an authenticated scan of an ASP.NET Core store

[nopCommerce](https://github.com/nopSolutions/nopCommerce) 4.80 (C#, ASP.NET
Core MVC; a store with catalog, cart, checkout, customer accounts, plugins,
and a large administration) on PostgreSQL, with its sample store, for an
authenticated scan as its administrator.

```sh
docker compose -f test/labs/nopcommerce/compose.yaml up -d
test/labs/nopcommerce/setup.sh          # install, sample data, restart, alice
test/labs/nopcommerce/snapshot.sh > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9007/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.com --login-url http://127.0.0.1:9007/login --trace trace.jsonl
test/labs/nopcommerce/snapshot.sh > after.txt && diff before.txt after.txt
docker compose -f test/labs/nopcommerce/compose.yaml down -v
```

Accounts: `scan@example.com` / `Scan-pass-12345` (administrator) and
`alice@example.com` / `Alice-pass-12345` (customer). `snapshot.sh` prints
customers and their roles, roles, permissions, every setting (hashed),
stores, languages, currencies, email accounts, message templates, scheduled
tasks, the sample catalog, topics, and plugins; counts of orders, reviews,
carts, addresses, and customers. Viewing the administration's dashboard
changes two settings itself (`adminareasettings.checklicense`,
`lastnewstitleadminarea`): expected.

## Results

What the lab found and fixed (see the changelog):

- **Plugins uninstalled by a GET.** `GET /Admin/Plugin/UninstallAndDeleteUnusedPlugins?names=...`
  was taken for a slug (more than three words), so its action words
  weren't read; payloads uninstalled five plugins. Words run together are a
  controller's action; only hyphenated or underscored ones are a title.
- **The scan renamed its own account.** The account page's Email field holds
  the sign-in name; a payload made it `scan@example.comyw3tqk18`, and the
  scan couldn't have signed in again. A field holding `--login-user`, in a
  form that saves it, isn't injected into.
- **Half the requests checked the session.** nopCommerce renews a cookie by
  clearing it and setting it again in one response; each was taken for a
  sign-out (75,147 checks). Only a cookie's last `Set-Cookie` counts now.
- **A lost session went unnoticed**: signing in lands on the store's home,
  which anyone may see; the account's pages it links to (`/Admin`) confirm a
  lost session now.
- **A product named Ray-Ban** was held as a ban (its link's text), and
  headers with line breaks were 81 failed requests.

nopCommerce 4.80 has no injection a scan found. Findings: JavaScript
libraries with known flaws, the Host header reflected, the password policy's
minimum length, cookies without SameSite or HttpOnly, cookies on cacheable
pages, scripts without SRI, and missing headers.
