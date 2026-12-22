---
layout: post
title: "Scan your app with GitHub Actions, sign-up and password reset included"
date: 2026-12-21 10:00:00 -0500
description: A step-by-step guide to the yawast GitHub Action, using Mailpit as a mailbox so the scan can register accounts, follow activation links, and test password resets.
---

Some of the most serious flaws in a web application are in its account handling: a password reset link that works twice, a session that outlives a password change, a page that shows one user another's data. Automated scans often miss them, because testing them takes several accounts and a mailbox. The scanner has to sign up, open the email, and follow the link, as a person would.

yawast can do that. This guide sets up a GitHub Actions workflow that starts your application, gives yawast a mailbox to read, and lets it create the accounts it needs. By the end you'll have:

- a scheduled scan of a disposable copy of your application;
- tests of activation, password reset, lockout, and access between accounts;
- findings in GitHub code scanning, and a full HTML report.

You need an application that runs in Docker Compose and sends its email over SMTP. Everything here works with yawast 0.16.0.

## Why a disposable copy

The account tests need `--level intrusive`. At that level yawast registers accounts, submits forms, uploads files, and enters wrong passwords to see whether an account locks. **Don't point this configuration at production, or at a staging site other people rely on.** A copy that the job creates and throws away has no such problem, and since its credentials are worthless elsewhere, they can sit in the repository.

## Step 1: Start with a basic scan

First get a small scan working, without accounts. Save this as `.github/workflows/security-scan.yml`:

{% raw %}
```yaml
name: security-scan
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  yawast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: docker compose up -d --build
      - uses: adcaudill/yawast2/action@v0.16.0
        with:
          target: http://localhost:8080
          profile: app
          args: --wait 90s
          fail-on: none
```
{% endraw %}

Change the port to your application's, merge the workflow to your default branch, and run it from the **Actions** tab. The findings appear on the job's summary page. If your repository is public, so is that page: add `summary: "false"` under `with:` first.

- `profile: app` leaves out what a copy on a runner can't answer for, such as TLS, DNS, and HSTS.
- `--wait 90s` gives the application time to start.
- `fail-on: none` lets you see what's there before anything fails the build.

This scan only sees what a visitor sees. The next steps get it inside.

## Step 2: Give the application a mailbox

[Mailpit](https://mailpit.axllent.org/) is a small mail server for testing. It accepts whatever your application sends, delivers nothing to the outside world, and lets yawast read it all over POP3. Because it takes mail for any address, each account can have its own.

Save this as `compose.scan.yaml`, next to your usual Compose file:

```yaml
services:
  mail:
    image: axllent/mailpit:v1.35.1
    environment:
      MP_POP3_AUTH: "scan:scan-mailbox"      # turns POP3 on: user:password
      MP_SMTP_AUTH_ACCEPT_ANY: "true"        # accept any SMTP login
      MP_SMTP_AUTH_ALLOW_INSECURE: "true"    # without TLS
    ports:
      - "127.0.0.1:1110:1110"   # POP3, for yawast
      - "127.0.0.1:8025:8025"   # web view, for you

  app:
    environment:
      # Use your application's own names for these settings.
      APP_URL: http://localhost:8080
      SMTP_HOST: mail
      SMTP_PORT: "1025"
    depends_on: [mail]
```

This assumes your application's service is called `app`. Four things to get right:

1. **The application's own URL must match the scan's target exactly.** It goes into the emailed links, and yawast only follows links to the host it's scanning. `localhost` and `127.0.0.1` count as different hosts.
2. **Whatever sends the email must be running.** If your application queues mail for a worker, start the worker too.
3. **Sign-up must be open, with no CAPTCHA.** yawast doesn't attempt a sign-up form that has one, so turn it off for this copy.
4. **Leave rate limits and account lockout on.** They're part of what's being tested.

If your application runs directly on the runner instead of in Compose, publish Mailpit's SMTP port as well (`"127.0.0.1:1025:1025"`) and use `localhost` as the SMTP host.

## Step 3: Describe the accounts

Save this as `yawast.yaml`:

```yaml
target: http://localhost:8080
level: intrusive
wait: 90s
max-time: 2h

auth:
  accounts:
    - name: admin
      role: admin
      form: {user: admin@example.test, password: Admin-only-in-ci-1}

  inbox:
    address: scan@example.test
    pop3: {host: localhost, port: 1110, user: scan, password: scan-mailbox, tls: none}

  register:
    count: 2
```

- **`accounts`** is an administrator you create. yawast signs in as it and crawls what it can reach. Its `role` tells yawast that ordinary users shouldn't be able to open those pages.
- **`inbox`** is Mailpit. yawast registers with addresses like `scan+yw3k9x2@example.test`, so it can tell one account's mail from another's.
- **`register`** lets yawast create accounts. Two gives it a pair to compare, to see whether one can read the other's data. Some checks register one more for themselves, so they can lock, change, or delete it freely.

`max-time` stops a scan that runs too long. The step then fails, but you still get a report of what was tested.

yawast finds the sign-up and sign-in forms by itself. If yours are somewhere unusual, name them: `url: /join` under `register`, or `url: /staff/login` inside `form`.

## Step 4: The full workflow

Replace the workflow from step 1 with this one:

{% raw %}
```yaml
name: security-scan
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * *"

permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  yawast:
    runs-on: ubuntu-latest
    timeout-minutes: 150
    env:
      COMPOSE_FILE: compose.yaml:compose.scan.yaml
    steps:
      - uses: actions/checkout@v7

      - name: Start the application and its mailbox
        run: docker compose up -d --build --wait

      - name: Create the administrator
        # Your application's own command goes here.
        run: docker compose exec -T app ./create-admin admin@example.test Admin-only-in-ci-1

      - uses: adcaudill/yawast2/action@v0.16.0
        with:
          config: yawast.yaml
          profile: app
          fail-on: high

      - name: Send findings to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: yawast.sarif
          category: yawast

      - name: Write the HTML report
        if: always()
        run: yawast report yawast.json --format html -o yawast.html

      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: yawast
          path: |
            yawast.html
            yawast.json
```
{% endraw %}

`--wait` holds the job until each service's health check passes, so give your application one. Without it, the next step can run before the application is ready.

Create the administrator before the scan starts. Many applications make the first account on an empty site its administrator, and if that were one yawast registered, the access tests would mean little.

A full scan at this level takes a while: 47 minutes on the small application we tested, and longer on a bigger one. While you're getting the setup right, add this line under `with:` to run only the account checks and the crawl they rely on, which took about half as long:

```yaml
          args: "--checks 'recon.*,discovery.*,auth.*'"
```

The `if: always()` steps matter because the action fails the job when it finds something at or above `fail-on`, which is when you most want the report. Expect that on the first run, until you've been through what it found.

**If your repository is public,** its job summaries and artifacts can be seen by others, and they'd describe flaws you haven't fixed. Set `summary: "false"` on the action and drop the last two steps. Code scanning alerts are only shown to people with write access, and you can get the full report by running the scan yourself, as in step 5. In a private repository, code scanning needs GitHub Code Security, so without it, drop the SARIF step and use the report.

## Step 5: Check that it got in

A scan that couldn't sign up still finishes, with fewer findings. That can look like good news, so check the first run. Open `yawast.html` and look for this note under the sign-in check (`auth.login`):

```text
registered 2 account(s) on the site, which remain there: registered-1 (scan+yw…@example.test), registered-2 (scan+yw…@example.test)
```

If it isn't there, the note in its place says what went wrong. You can also print every note from the JSON report, which is the quickest way to see what a scan didn't test, and why:

```sh
jq -r '.checks[] | select(.notes) | .id as $id | .notes[] | "\($id): \(.)"' yawast.json
```

It's easier to sort out problems on your own machine. [Install yawast](/installation/), and use the same files:

```sh
export COMPOSE_FILE=compose.yaml:compose.scan.yaml
docker compose up -d --build --wait
docker compose exec -T app ./create-admin admin@example.test Admin-only-in-ci-1   # yours here
yawast scan --config yawast.yaml --profile app --format json -o yawast.json
yawast report yawast.json --format html -o yawast.html
```

Mailpit shows every message at `http://localhost:8025`.

| If this happens | Check |
|---|---|
| No email in Mailpit | the application's SMTP settings, and its mail worker |
| Email arrives, but the account isn't confirmed | the link in the email: is it to the same host as `target`? |
| No sign-up form found | that sign-up is open; then set `register: {url: ...}` |
| The sign-up form has a CAPTCHA | that it's off in this copy |
| The site refuses the address | whether it accepts `+` in addresses |

## What this tests

With accounts and a mailbox, yawast tests what happens around the sign-in, on accounts it made for the purpose:

| Area | Questions it answers |
|---|---|
| Activation | Are the emailed tokens guessable? Does a link work twice? Can an account sign in before it's confirmed? |
| Password reset | Can a forged `Host` header put an attacker's address in the emailed link? Does an older link still work after a newer one? Are other sessions ended, and is the owner told? |
| Sign-in | Does the account ever lock? Does sign-up or sign-in reveal which addresses have accounts? |
| Account changes | Does a password or email change ask for the current password? Are common breached passwords accepted? |
| Sessions | Does a session survive signing out, a password change, or the account being deleted? |
| Access | Can one user open another's pages? Can an ordinary user open the administrator's? |

We tried this guide's configuration, and the two-factor option below, on an open-source wiki. yawast registered its accounts, confirmed them from Mailpit, and found, among other things, that:

- the sign-up page says when an address already has an account;
- resetting a password leaves existing sessions signed in, and sends the owner no notice;
- a password can be changed to `Password1234567!`, one of the most common in breaches.

Finding any of these takes a real account, and a mailbox to confirm it from.

It also reported, as high severity, that one user could open profiles and books the site had only linked for another. In a wiki, that's by design. **Expect some findings like this, where only you know what your application intends, and the occasional one that's simply wrong.** Read each one's evidence in the HTML report. If there's nothing to fix, record that in `yawast.yaml`:

```yaml
ignore:
  - rule: auth.access.idor
    url: /user/
    reason: member profiles are visible to every signed-in user by design
```

An ignored finding stays in the report with its reason, but no longer fails the build. A rule can also have an [expiry date](/ci/#accepting-findings-ignore-rules), so that a risk you've accepted comes back for review.

## Going further

**Test two-factor authentication.** If your application supports authenticator apps, yawast can set one up on each account it registers, then try to get around it: skipping the code, using one twice, guessing without limit, or resetting the password instead.

```yaml
  register:
    count: 3
    totp: true
```

**Give it your API description.** Add `openapi: [api/openapi.yaml]` to `yawast.yaml`, and yawast tests operations that no page calls.

**Scan pull requests quickly, and everything nightly.** The full scan is too slow to wait for on each push. A second workflow triggered by `pull_request` can run the basic scan from step 1 with `fail-on: high`, and leave the accounts to the schedule.

**Scan the real deployment too.** This copy says nothing about your production TLS, headers, or DNS. Run a separate scan of the live site at the default level, without `profile: app`.

The [CI guide](/ci/) covers the action's other inputs, and [Scanning websites](/web/#email-an-inbox-for-codes-and-links) explains each account test in detail.
