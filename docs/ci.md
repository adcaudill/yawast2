---
layout: doc
title: CI pipelines
permalink: /ci/
description: Run yawast in CI — fail builds on findings, upload SARIF to GitHub code scanning, and keep results machine-readable.
lede: yawast was built to run unattended. Its output is versioned and machine-readable, its rule IDs and fingerprints are stable, and its exit codes are part of its contract.
---

## GitHub Actions

The yawast action installs yawast (the release matching the action's tag, with its checksum verified), scans, writes SARIF and a summary on the job page, and fails the step on findings at or above `fail-on`:

{% raw %}
```yaml
name: security-scan
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  yawast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7      # for the config file
      - uses: adcaudill/yawast2/action@v{% endraw %}{{ site.data.release.version }}{% raw %}
        with:
          config: yawast.yaml          # or target: https://staging.example.com
          fail-on: high
        env:
          STAGING_API_TOKEN: ${{ secrets.STAGING_API_TOKEN }}   # used as ${STAGING_API_TOKEN} in yawast.yaml
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: yawast.sarif
          category: yawast
```
{% endraw %}

Inputs: `target`, `config`, `profile` (`app`; see below), `args` (more arguments, shell-quoted), `fail-on` (default `high`), `report` (the JSON report, default `yawast.json`), `sarif` (default `yawast.sarif`; empty for none), `summary` (default `true`), and `version` (a release, `latest`, or `none` for yawast already on the path). Outputs: `report`, `sarif`, and `exit-code`, set when the step succeeds; when it fails on findings, the files are still where the inputs say, for `actions/upload-artifact` with `if: always()`. The action runs on Linux and macOS runners; for others, use the [container image](/installation/#container-image).

### An app the job runs itself

For DAST on every pull request, run the application in the job and scan it there. `profile: app` tests the application and leaves out deployment checks (TLS, DNS, HSTS, server banners, proxies and caches), which a local server can't answer for. A target on the runner is scanned without a rate limit, and since the instance is thrown away, the intrusive level is safe to use:

{% raw %}
```yaml
jobs:
  dast:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci && npm run build
      - run: npm start &                    # the production build, not a dev server
      - uses: adcaudill/yawast2/action@v{% endraw %}{{ site.data.release.version }}{% raw %}
        with:
          target: http://localhost:3000
          profile: app
          args: --wait 60s --level intrusive
          fail-on: medium
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: yawast.sarif
          category: yawast
```
{% endraw %}

Deployment configuration still needs checking: scan staging or production with the default profile on a schedule.

### Without the action

The same, by hand:

{% raw %}
```yaml
name: security-scan
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  yawast:
    runs-on: ubuntu-latest
    steps:
      - name: Install yawast
        run: |
          version=$(curl -fsSL https://api.github.com/repos/adcaudill/yawast2/releases/latest | jq -r .tag_name)
          curl -fsSL "https://github.com/adcaudill/yawast2/releases/download/${version}/yawast_${version#v}_linux_amd64.tar.gz" | tar xz yawast
          sudo install yawast /usr/local/bin/

      - name: Scan staging
        run: yawast scan https://staging.example.com --format json -o yawast.json --fail-on high

      - name: Report
        if: always()
        run: |
          yawast report yawast.json --format sarif -o yawast.sarif
          yawast report yawast.json --format markdown >> "$GITHUB_STEP_SUMMARY"

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: yawast.sarif
          category: yawast
```
{% endraw %}

`yawast report` renders a saved JSON report in any format, so one scan gives the SARIF and the job summary (and, with `--format html`, a report to keep as an artifact). Findings then appear in the repository's **Security → Code scanning** tab. Each rule's description and remediation come with it.

## Failing the build

`--fail-on <severity>` makes yawast exit `1` when any finding is at or above that severity. Without it, a scan that runs exits `0` whatever it finds. A usage or runtime error, including an unreachable target, exits `2`, so a broken scan doesn't pass as a clean one.

```sh
yawast scan https://staging.example.com --fail-on medium
```

Observations (technologies, TLS details, DNS records) never affect the exit code, SARIF, or fingerprints.

## Keeping scans fast and focused

### Limiting the URLs it touches

Shared staging environments have pages a scanner must never touch: sign-out, deletes, admin actions, third-party callbacks. yawast already [leaves alone](/usage/#requests-yawast-leaves-alone) requests that look like these, but it goes by names, and an application's names can be anything. `--exclude-url` takes path prefixes, or regular expressions (prefixed with `re:`) matched against the whole URL; `--include-url` limits the scan to what matches:

```sh
# Never touch these
yawast scan https://staging.example.com --exclude-url /logout,/admin/ --exclude-url 're:[?&]action=delete\b'

# Only the API
yawast scan https://staging.example.com/api/ --include-url /api/
```

The scope is enforced in yawast's HTTP client, so the crawler and every check honor it; requests it refused are counted as `stats.out_of_scope_requests` in the report. It applies to URLs on the target's domain (fetching a certificate authority's revocation data is not affected). The headless browser, used for client-rendered pages, loads only pages in scope, but requests their own scripts make are not filtered.

### Testing an API from its description

A deployed API often doesn't serve its OpenAPI document, but the repository has it. `--openapi` reads documents from files (or URLs) and tests their GET and POST operations on the target, whatever servers the document names, so a spec that lists production still tests staging. `--graphql-schema` does the same for a GraphQL schema (SDL, or an introspection result), at `--graphql-url` (default `/graphql`), and `--wsdl` for a SOAP service's WSDL:

```sh
yawast scan https://staging.example.com --openapi api/openapi.yaml --graphql-schema api/schema.graphql \
  --checks 'discovery.openapi,http.graphql,inject.*'
yawast scan https://staging.example.com --wsdl services/Inventory.wsdl --level intrusive --checks 'discovery.wsdl,inject.*'
```

A gRPC service is scanned as a target of its own, or beside the web application with `--grpc`; a service without reflection needs its schema, which the repository has:

```sh
yawast scan https://staging.example.com --grpc staging-api.internal:443 --grpc-proto proto/api/v1/api.proto \
  --header "Authorization: Bearer $API_TOKEN" --checks 'http.grpc,inject.*'
```

An MCP server deployed beside the application is found at the usual paths (`/mcp`, `/sse`); `--mcp` names one elsewhere, and the scan's `--header` reaches one that wants a token. Testing its tools for injection calls them, so write tools wait for `--level intrusive`, destructive ones are never called, and `--mcp-exclude-tools` holds back more:

```sh
yawast scan https://staging.example.com --mcp /api/mcp --header "Authorization: Bearer $MCP_TOKEN" \
  --checks 'http.mcp,inject.*' --mcp-exclude-tools 'send_*'
```

### Choosing checks

A pull request pipeline rarely needs everything. Scope the scan:

```sh
# Passive checks only: no attack payloads
yawast scan "$PREVIEW_URL" --level passive --fail-on high

# The checks that matter for this service
yawast scan "$PREVIEW_URL" --checks 'discovery.crawl,http.*,inject.*' --max-time 10m

# Just the TLS configuration
yawast tls api.example.com:443 --fail-on medium
```

## Keeping settings in the repository

`--config` reads settings from a YAML file, so the pipeline's command stays short and the settings are reviewed like code. Keys are the command's flag names; `target` names the target (when the command line gives none), and `ignore` holds ignore rules. `${NAME}` is replaced by the environment variable `NAME`, which must be set, so secrets stay in the CI system's secret store:

```yaml
# yawast.yaml
target: https://staging.example.com
level: safe
fail-on: medium
format: sarif
output: yawast.sarif
exclude-url: [/logout, /admin/]
header:
  - "Authorization: Bearer ${STAGING_API_TOKEN}"
ignore:
  - rule: http.headers.permissions-policy.missing
    reason: no browser features in use; tracked in SEC-142
    expires: 2027-03-31
```

```sh
yawast scan --config yawast.yaml
```

Flags on the command line win over the file. Credentials given with `--header` and `--cookie` (or their keys in the file) are redacted from the report.

To sign in, describe the accounts under `auth:`: a sign-in form, HTTP Basic, a bearer token, or API key headers, each with its secrets taken from the environment (`{env: NAME}`) or a file. See [Accounts in a configuration file](/web/#accounts-in-a-configuration-file).

```yaml
auth:
  accounts:
    - name: ci
      bearer: {env: STAGING_API_TOKEN}
```

## Accepting findings: ignore rules

An ignore rule marks findings you have dealt with: a fingerprint (one finding), a `rule` (a pattern such as `http.headers.*`), a `url` (a path prefix such as `/legacy/`, or a `re:` regular expression), or a combination, each with a required `reason` and an optional `expires` date, after which the rule stops applying (and yawast says so), so accepted risks come back for review. Put them under `ignore:` in the config file, or in a file of their own:

```sh
yawast scan https://staging.example.com --ignore-file .yawast-ignore.yaml --fail-on low
```

Ignored findings stay in the report, with a `suppression` saying why, and SARIF marks them suppressed; they don't count toward `--fail-on`.

## Failing only on new findings: baselines

`--baseline` compares the scan with a previous JSON report. Findings in it are `unchanged`, the rest `new`, and only new ones count toward `--fail-on`. A pull request pipeline can keep the main branch's last report as an artifact and fail only on what the change introduced:

```sh
yawast scan "$PREVIEW_URL" --baseline main-report.json --fail-on low --format json -o report.json
```

Findings are matched by `fingerprint`: a hash of the rule, normalized URL, method, parameter, and key, which stays the same from run to run as long as the issue is the same. SARIF records the state as `baselineState`; text output lists only new findings, with the others counted in the summary.

## Scanning an application the job starts

When the job starts the application itself (a service container, or a process in the background), the scan can begin before it is ready. `--wait` keeps trying the target for up to that long before scanning:

```sh
docker compose up -d app
yawast scan http://localhost:8080 --wait 90s --fail-on high
```

## Other CI systems

yawast is a single binary with no dependencies, so any runner that can download a file can run it, and the [container image](/installation/#container-image) (`ghcr.io/adcaudill/yawast`, or `:chrome` with a browser) can be a job's image. Use `--format json` (or `jsonl`, for long scans that stream results) and the exit codes. See [Output formats](/output/) for the report schema.

GitLab, Jenkins, and Azure DevOps show JUnit XML as test results. In GitLab:

```yaml
dast:
  stage: test
  image:
    name: ghcr.io/adcaudill/yawast:latest
    entrypoint: [""]
  script:
    - yawast scan "$STAGING_URL" --format junit -o yawast.xml --fail-on high
  artifacts:
    when: always
    reports:
      junit: yawast.xml
```
