# Email header injection: contact forms that send email

Three contact forms send their mail to
[Mailpit](https://github.com/axllent/mailpit). Mailpit's POP3 serves every
message it receives, so the scan reads them all.

| Site | Port | Form |
|---|---|---|
| PHP 8.3 | 9020 | `contact.php`: name and address into `From`, subject into `Subject`, with `mail()` (vulnerable on purpose); `safe-contact.php`: the address validated, line breaks taken out, the visitor in `Reply-To` |
| WordPress 6.8 | 9021 | `/contact/`: Contact Form 7 6.1.1 (the last for WordPress 6.8), its default form, posted by script; the blog's comment form too |

```sh
docker compose -f test/labs/mailheader/compose.yaml up -d --build
test/labs/mailheader/setup.sh
cat > mail.yaml <<'YAML'
target: http://127.0.0.1:9020/     # or 9021
auth:
  inbox:
    address: scan@lab.test
    pop3: {host: 127.0.0.1, port: 1111, user: scan, password: Scan-mail-12345, tls: none}
YAML
yawast scan --config mail.yaml --checks 'recon.*,discovery.*,inject.email-header' --level intrusive
docker compose -f test/labs/mailheader/compose.yaml down -v
```

Mailpit's web view is at http://127.0.0.1:8027/.

## Results

- **`contact.php`:** found through the address (CRLF and a bare LF) and the
  name (CRLF). The subject isn't injectable, because PHP's `mail()` replaces
  line breaks in the subject (and the recipient) with spaces. Only its
  additional headers take them as given.
- **`safe-contact.php`:** nothing. The address fails validation, and the
  name and subject arrive with the line breaks as spaces.
- **Contact Form 7:** nothing. Its emails arrive with the subject as
  `Security scan testCc: scan+…`, line breaks removed, and it puts the
  visitor's address in `Reply-To` through PHPMailer, which refuses a line
  break there. The comment form's moderation email is safe too.

Run with the discovery checks, the WordPress scan also showed
`discovery.params` submitting Contact Form 7's form dozens of times while
guessing parameter names, each submission an email to the site's owner.
