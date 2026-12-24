# Registration by invitation

Six apps where nobody signs up: an administrator invites each user. They
send their mail to [Mailpit](https://github.com/axllent/mailpit), whose POP3
mailbox reads every message. For `register: {invite: true}`
([docs](../../../docs/web.md#accounts-made-by-invitation)).

| App | Port | Where the form is | Role control | How the account is taken up |
|---|---|---|---|---|
| Ghost 5.80 | 9041 | Settings, Staff, "Invite people": a dialog at `#/settings/staff/invite` | radios drawn by the page (Contributor chosen) | an emailed link to a page with a name and password |
| Grafana 12.2 | 9042 | `/admin/users/create`; and `/org/users/invite` | none; and radios | the password the administrator typed; and an emailed link |
| Metabase 0.62 | 9043 | `/admin/people/new` | groups | an emailed link that sets the password; without SMTP, a temporary password shown to the administrator |
| Directus 10.8 | 9044 | an icon without a name on the user directory: a dialog | a read-only input, **Administrator chosen** | an emailed link that sets the password |
| n8n 1.65 | 9045 | Settings, Users, "Invite": a dialog | a custom control (Member chosen) | an emailed link to a page with a name and password |
| Mealie 1.12 | 9046 | `/admin/manage/users/create` | a required group, in a custom control | the password the administrator typed |

```sh
docker compose -f test/labs/invite/compose.yaml up -d
test/labs/invite/setup.py       # the administrators; an Editor role in Directus
test/labs/invite/validate.py    # two accounts by invitation on each app
docker compose -f test/labs/invite/compose.yaml down -v
```

The administrators are `siteadmin` (Grafana), `siteadmin@example.com`
(Directus, which refuses `.test` addresses), `admin@vulhub.org` /
`Vulhub123` (n8n, made by its image), and `siteadmin@lab.test`, all but
n8n's with the password `Siteadmin-pass-12345`. Mailpit's web view is at
http://127.0.0.1:8027/.

The [register lab](../register/)'s eleven apps with an administrator make
users too: with it set up, `validate.py --register` does the same there.

## Things the apps needed

- **Ghost:** its "New member" form adds a newsletter's reader, not a user.
  The site refuses it (or it brings no invitation), and the scan looks for
  another. An address that differs only after `#` doesn't load the page
  again, and a dialog still closing was filled in for nothing.
- **Directus:** the role is a read-only input with no label for assistive
  tech, on Administrator. The scan reads what any control shows as the
  current choice, and sends nothing while that's an administrator's. Before
  `setup.py` adds the Editor role, it refuses, and says why. Directus also
  makes the user and then fails, without an email: sending the same address
  again works, and leaves no second account.
- **Mealie:** the group doesn't say it's required until the form is sent.
- **Metabase:** its password hint reads as a refusal while the page is still
  taking the password, for longer when it has just started. Test it from
  cold (`docker compose rm -sfv metabase`, then `up -d` and `setup.py`),
  several times. Killed for want of memory (both labs together need more
  than 8 GB), its database gives errors on new users' first sign-in: make it
  again.
- **Mattermost** (register lab): with email invitations off, the default, the
  dialog finds "no one", and "Copy invite link" is the only way in. With
  them on (`mmctl config set ServiceSettings.EnableEmailInvitations true`),
  its input takes the address only once the server has suggested it.
- **Gitea** (register lab): the first sign-in asks for a new password. Its
  email links to the sign-in page, which takes nothing up.
- **n8n:** its sign-in can take seconds to answer while others are signing
  in; judged before the answer, it passed for a refusal.
- **OpenProject** (register lab): the home page's "Invite user" is a wizard
  that asks for a project first, not an address. The scan passes it by for
  the form at `/users/new`.
- **Nextcloud** (register lab): a first-run wizard covers the form.
- **Wiki.js** (register lab): a dialog without a dialog's role, and a
  password shown as text.
