# An inbox: email codes read over IMAP and POP3

[GreenMail](https://greenmail-mail-test.github.io/greenmail/) as the
scan's mailbox (SMTP in; IMAP and POP3 out), and
[Ghost](https://github.com/TryGhost/Ghost) 6, which emails staff a
verification code ("394449 is your Ghost sign in verification code") when
they sign in from a device it doesn't know, and sends its mail to GreenMail.

```sh
docker compose -f test/labs/inbox/compose.yaml up -d
python3 test/labs/inbox/setup.py        # the owner, owner@lab.test / Owner-pass-12345
cat > inbox.yaml <<'YAML'
target: http://127.0.0.1:2370/ghost/
auth:
  inbox:
    address: owner@lab.test
    plus-addressing: false
    imap: {host: 127.0.0.1, port: 3143, user: owner@lab.test, password: Owner-mail-12345, tls: none}
    # or pop3: {host: 127.0.0.1, port: 3110, user: owner@lab.test, password: Owner-mail-12345, tls: none}
  accounts:
    - name: owner
      form: {user: owner@lab.test, password: Owner-pass-12345, url: http://127.0.0.1:2370/ghost/}
YAML
yawast scan --config inbox.yaml
docker compose -f test/labs/inbox/compose.yaml down -v
```

GreenMail's mailbox for `owner@lab.test` is read with that address and
`Owner-mail-12345`. The first sign-in after setup is trusted. Each later
one, from a new session, gets a code.

## Results

- Over IMAP and over POP3 alike, the scan signed in to Ghost's admin (an
  Ember single-page app): the password, then the code from the email Ghost
  sent (`second_factor: email code` in the `auth.session` observation).
  Neither password is in the report.
- IMAP is read read-only, with `BODY.PEEK`, so the owner's mail stays
  unread. POP3 never deletes. Only messages that arrive after the sign-in
  begins count, so an old code in the mailbox is never used.
- An interactsh inbox (`oob: true`, with the OOB lab's interactsh-server):
  an email sent to the address yawast made (`signup@<id>.oast.lab`) was
  recorded by the server's SMTP service, and yawast read its subject, code,
  and confirmation link from it.
