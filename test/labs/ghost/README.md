# Ghost: an authenticated scan of a Node.js single-page app

[Ghost](https://github.com/TryGhost/Ghost) 5.80 (Node.js and Express; its
public site rendered on the server, its admin an Ember single-page app at
`/ghost/` that talks to a JSON API), on SQLite, for an authenticated scan
as the site's owner: that the scan signs in through the app's own page,
keeps its session, renders and crawls the admin app, tests its API, and
changes nothing it shouldn't.

```sh
docker compose -f test/labs/ghost/compose.yaml up -d
python3 test/labs/ghost/setup.py            # the owner account, posts, a page, a member
python3 test/labs/ghost/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:8991/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.test --login-url 'http://127.0.0.1:8991/ghost/#/signin'
python3 test/labs/ghost/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/ghost/compose.yaml down -v
```

The site is at http://127.0.0.1:8991/ (admin: `/ghost/`, as
`scan@example.test` / `Scan-pass-12345`). Ghost 5.80 predates staff device
verification (a code sent by email to a new device's sign-in), which a scan
can't receive. Mail goes nowhere (`mail__options__host` is closed).
`snapshot.py` prints the settings, staff, invitations, content, members,
integrations, newsletters, offers, collections, snippets, recommendations,
and themes.

## Results

As of yawast 0.16.0 in development: about 4 minutes and 18,000 requests.
Ghost's API validates what it's sent (400 and 422 for most probes), and
5.80 has no injection a scan should find; the findings are the admin's
bundled libraries (`js.vulnerable.high`: Ember's vendor bundle), a missing
`integrity` on the theme's script, a source map, and no security.txt.
Nothing the snapshot covers was changed (see below for collections).

What the lab found and fixed (see the changelog):

- **The admin app wasn't crawled.** Client-side routes were read once per
  site, from the first shell rendered: the public theme's (its members'
  portal links, `#/portal/signup`), so the admin's 28 routes were never
  found. They're read once per app now (an app is the scripts its shell
  loads): 3 injection points became 74, 62 of them the admin's API.
- **The admin page wasn't recognized as a shell.** Ember draws into
  `<body>` with no mount element, and `/ghost/` has nothing but a loading
  indicator and scripts. Such a page, or an Ember app's configuration
  `<meta>`, is a shell now.
- **The session couldn't be checked.** A lost session is confirmed at a
  request the app made once signed in; only the site root's were looked
  at, and Ghost's root is its public blog. The sign-in page's own requests
  (`users/me`) count now, for the session guard and for `auth.sessions`.

Not found, or not tested:

- **Collections.** The admin's "new collection" request is an injection
  point, and each injection request created one: 929 collections, titled
  `yawast` or with the payloads, much as WordPress's comment forms got a
  comment per request.
- **Signing out** isn't tested: Ghost's sign-out is in a user menu, not a
  link on the page.
- **Members' sign-in** (`/members/api/send-magic-link/`) is rate limited:
  the scan's requests were answered 429 after a few.
