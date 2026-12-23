---
layout: post
title: "What is your site telling third parties?"
date: 2026-12-20 10:00:00 -0500
description: Analytics, session replay, and ad pixels can collect passwords, health data, and card numbers without anyone deciding they should. Why that's a security and compliance problem, and how to catch it when it starts.
---

In November 2019, a Swedish bank's Meta pixel began collecting more than it should. New functions in the pixel had been switched on by mistake, and for a year and a half it sent Meta the details of up to a million customers: loan amounts, account numbers, the value of their holdings, and social security numbers. The bank turned the pixel off when it found out, and Meta confirmed it had deleted the data. The Swedish regulator still [fined the bank about €1.3 million](https://www.edpb.europa.eu/news/swedish-sa-administrative-fine-against-bank-for-transferring-customer-data-to-meta_en).

Nobody broke in. A third-party script the bank had chosen to load did what its settings told it to.

Most sites load scripts like that: analytics, session replay, error reporting, support chat, ad pixels. Each one runs with the page's own access, so it can read whatever a visitor types. What it sends home depends on its settings, its version, and the page around it, and any of those can change.

## How it happens

Leaks like these are often nobody's decision. They come from defaults, and from small mistakes:

- **Session replay records a form.** Replay tools mask what people type, until someone turns masking off to debug a problem, or a custom field isn't recognized as sensitive.
- **Analytics records the page's address.** If the address holds a password reset token, or an email address, the analytics service now has it too.
- **An event carries too much.** A developer passes the whole form to a `track()` call, and the card number goes along with the plan name.
- **An error report includes its context.** The failing request goes to the error tracker with its URL, and the session token inside it.

## Why it matters

**It's a security problem.** A password or a live reset token in an analytics account can be used by anyone who can read that account: the vendor's staff, your marketing agency, or whoever breaches either of them. Your own access controls and logging don't apply there.

**It's a privacy problem.** People gave that information to you. They usually have no idea that a third company received it, and once it has been copied, you depend on that company to delete it.

**It's a compliance problem.** Which rules apply depends on where you operate and what you collect, so take this as a list to raise with your privacy or legal team, not as legal advice:

- **GDPR** requires [a contract with each company that processes personal data for you](https://gdpr-info.eu/art-28-gdpr/), covering the type of data involved. Data sent by accident is unlikely to be in it. If it amounts to a breach, you may have [72 hours to notify the regulator](https://gdpr-info.eu/art-33-gdpr/) once you become aware of it.
- **HIPAA:** US [guidance on online tracking](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/hipaa-online-tracking/index.html) says that covered organizations may not use tracking technologies in a way that discloses protected health information to vendors impermissibly. A court struck down the part about visits to some public pages in 2024; the rest was left standing.
- **Health data outside HIPAA** can bring penalties too. In 2023, the US Federal Trade Commission [took action against GoodRx](https://www.ftc.gov/news-events/news/press-releases/2023/02/ftc-enforcement-action-bar-goodrx-sharing-consumers-sensitive-health-info-advertising) over claims that it shared users' health information with Facebook, Google, and others. GoodRx agreed to pay a $1.5 million penalty.
- **PCI DSS** has requirements for the scripts on payment pages to be [authorized, checked for integrity, and monitored for tampering](https://blog.pcisecuritystandards.org/new-information-supplement-payment-page-security-and-preventing-e-skimming). An authorized, untampered script can still collect a card number it shouldn't.
- **OWASP ASVS 5.0**, the standard many security assessments follow, asks you to verify that sensitive data isn't sent to untrusted parties, and gives user trackers as its example (V14.2.3).
- **Your own privacy policy** is a promise. It's hard to keep one about data you don't know you're sending.

## Why most scanners miss it

A traditional web scanner tests your server. It sends requests, reads the responses, and looks for signs of a flaw. This kind of leak never touches your server: the data goes from the visitor's browser straight to someone else's. To see it, a tool has to load the page in a real browser, fill it in, and read what leaves, often through several layers of compression and encoding.

When we [compared yawast](https://github.com/adcaudill/yawast2/blob/main/dev-docs/comparison.md) with ZAP, Burp Suite, Nuclei, Wapiti, and Nikto, we found no equivalent test in any of them. Some general scanners do report tokens leaking through the `Referer` header, which is one narrow case. There are also dedicated privacy and client-side monitoring products that cover this area well. The gap is that the scan most teams already run doesn't look, and a clean report is easily read as "nothing is leaking."

## How yawast checks

yawast looks for this in a normal scan. The `privacy.leaks` check runs at the default level, and only needs Chrome or Chromium installed. On each page it visits, it:

1. opens the page in a headless browser and records everything the page sends;
2. types made-up values into the fields, chosen by what each field asks for: an email address, a card number, a date of birth, a medication, a password;
3. raises a test error where an error reporting library is loaded, then leaves the page, since that's when many libraries send what they've collected;
4. decodes what was sent to other companies, and searches it for those values, and for the scan's own password, session, and tokens.

Because the values are invented for that scan, finding one in a request is proof, not a guess. If a request carries one of the scan's real secrets, yawast stops it in the browser, so the test doesn't cause the leak it's looking for.

We keep a [test site](https://github.com/adcaudill/yawast2/tree/main/test/labs/privacy) that uses real analytics and replay libraries, each with a common mistake. A scan of it takes under a minute, and reports what each one received. This is the list, leaving out the site's own collector, which was sent a password:

```text
Datadog (performance monitoring): a date of birth, health information
Google Analytics (analytics): a token from the page's URL
Google Tag Manager (tag manager)
Mixpanel (analytics): an email address
PostHog (analytics): a person's name, a phone number, an email address
Segment (analytics): a payment card number, a person's name
Sentry (error reporting): a token from the browser's storage
```

None of those libraries is at fault. Each one keeps the data private when it's set up correctly, and the test site has a correct version of every page to prove it.

Passwords are reported as critical. Tokens, card numbers, government IDs, and health information are high. Names, email addresses, and other personal data are low, because sending those is sometimes intended. That's for you to decide.

To run it on its own:

```sh
yawast scan https://staging.example.com \
  --checks 'recon.root,discovery.crawl,discovery.render,privacy.leaks'
```

## Checking once isn't enough

An audit tells you what your site sent that day. The Swedish bank's problem began when functions in its pixel were switched on, and went on for a year and a half. The things that decide what's collected are mostly outside your code review:

- **Tag managers** let people add or change scripts on the live site, with no deployment.
- **Vendors update their scripts,** and many sites load whatever the latest version is.
- **Settings change in a dashboard,** such as replay masking, or automatic capture of form fields.
- **Your own site changes.** A renamed field or a new form can slip past a masking rule that worked before.

It can happen with nobody involved at the site making a mistake. In 2018, Mixpanel told customers that its analytics had been [collecting passwords by accident](https://www.theregister.com/2018/02/07/mixpanel_slurped_passwords_in_library_update_slip/). A change in the React library had put copies of password values where Mixpanel's filter didn't look. Two ordinary updates, each reasonable alone, combined into a leak.

So check on a schedule, not only when you deploy, and compare each result with the last one you reviewed.

### Set up the comparison

First, run a scan and save the report:

```sh
yawast scan https://staging.example.com \
  --checks 'recon.root,discovery.crawl,discovery.render,privacy.leaks' \
  --format json -o privacy-baseline.json
```

Go through what it found. Fix what shouldn't be there, scan again, and keep the report that shows only what you've agreed to. That's your baseline. It describes your site in detail, so store it in a private repository.

Then compare against it every day. With GitHub Actions:

{% raw %}
```yaml
name: third-party-data
on:
  workflow_dispatch:
  schedule:
    - cron: "0 7 * * *"

permissions:
  contents: read

jobs:
  privacy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: adcaudill/yawast2/action@v0.16.0
        with:
          target: https://staging.example.com
          args: >-
            --checks 'recon.root,discovery.crawl,discovery.render,privacy.leaks'
            --baseline privacy-baseline.json
          fail-on: low
```
{% endraw %}

The job passes while nothing changes. When a vendor starts receiving something new, it fails, and names the vendor, the page, and the field. We tried this on the test site by leaving the card number out of the baseline. Of its 13 findings, the scan failed on that one alone:

| Severity | Finding | Location | Parameter |
|---|---|---|---|
| HIGH | Sensitive Personal Data Sent to a Third Party | /checkout | card_number |

The report also lists every vendor your pages contacted, including those that received nothing sensitive. That's worth reading from time to time. A company you don't recognize is a question to ask, even before it collects anything:

```sh
jq -r '.observations[] | select(.kind == "privacy.destinations") | .items[]' yawast.json
```

## Getting useful results

- **Scan what your visitors get.** If staging doesn't load the same tags as production, it can't show you what they send. Use the same tag manager container, or scan production as well. The check types into forms but doesn't submit them.
- **Expect made-up data in your analytics.** The invented values really are sent, which is how the test works. Point staging at a test account with each vendor where you can.
- **Mind the consent banner.** yawast doesn't accept cookies for you. If your tags wait for consent, they won't load, and a clean result says nothing about them. Scan a copy where they load without it.
- **Sign in.** The most sensitive forms are usually behind a sign-in. [Give yawast an account](/web/#accounts-in-a-configuration-file), and add `auth.login` to the list of checks.
- **Know what it can't see.** A scan visits up to 20 pages, starting with those most likely to leak. It sees what the browser sends, not what your servers pass on to a vendor afterwards.

If it finds something, fix the source first: mask the field, remove it from the event, or take the token out of the URL. Then ask the vendor to delete what it already has, and bring in whoever handles privacy for you. They'll need to know what was sent, to whom, and since when, and a history of scans helps to answer the last one.

Each finding's page explains the fix in more detail: [credentials](/rules/privacy.leak.credential/), [tokens](/rules/privacy.leak.secret/), [sensitive data](/rules/privacy.leak.sensitive/), and [personal data](/rules/privacy.leak.pii/).
