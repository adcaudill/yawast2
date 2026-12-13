# Passkeys: registering one, and signing in with it

[Gitea](https://github.com/go-gitea/gitea) 1.24, whose sign-in page offers
"Sign in with a passkey" and whose security settings add passkeys
("security keys"), at `http://localhost:8996`. WebAuthn needs a domain for
its relying party, and a secure context, which `localhost` is, so use
`localhost`, not `127.0.0.1`.

```sh
docker compose -f test/labs/passkey/compose.yaml up -d
python3 test/labs/passkey/setup.py        # alice / Alice-pass-12345
YAWAST_LOGIN_PASSWORD=Alice-pass-12345 yawast auth passkey register http://localhost:8996/user/settings/security \
  --login-user alice --login-url http://localhost:8996/user/login --out alice.passkey.json
cat > passkey.yaml <<'YAML'
target: http://localhost:8996/
auth:
  accounts:
    - name: alice
      passkey: {credential: {file: alice.passkey.json}, url: /user/login}
YAML
yawast scan --config passkey.yaml
docker compose -f test/labs/passkey/compose.yaml down -v
```

## Results

- `yawast auth passkey register` signed in with the password, pressed the
  security page's "Add Security Key" (filling in its nickname field, not the
  OpenID field on the same page), and saved the passkey Chrome's virtual
  authenticator created (RP ID `localhost`, Gitea's user handle) to a file
  only its owner can read.
- Signing in with the passkey alone, through "Sign in with a passkey",
  worked (`method: passkey` in the `auth.session` observation).
  `auth.sessions` signed in with it again for its session fixation and
  sign-out tests.
- Gitea also treats a registered key as a second factor after the
  password. `form: {user, password, passkey: {file: alice.passkey.json}}`
  signed in that way. Without the passkey, the scan reported "asks for a
  passkey or security key after the password", and didn't take Gitea's key
  page for signed in.
