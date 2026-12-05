package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/adcaudill/yawast2/internal/asn"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/output"
	"github.com/adcaudill/yawast2/internal/retire"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/internal/version"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

type scanOpts struct {
	checks, tags, exclude []string
	enable                []string
	level                 string
	format                string
	outFile               string
	failOn                string
	proxy                 string
	headers               []string
	cookie                string
	userAgent             string
	rate                  float64
	timeout               time.Duration
	maxTime               time.Duration
	concurrency           int
	timeDelay             time.Duration
	maxPages              int
	usernames             []string
	versionData           string
	retireData            string
	filesWordlist         string
	dirsWordlist          string
	dnsServers            []string
	asnData               string
	trustStore            string
	browser               string
	render                string
	loginUser, loginPass  string
	loginURL              string
	phpPage               string
	stackMode             string
	assume                []string
}

func newScanCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{}
	cmd := &cobra.Command{
		Use:   "scan <url>",
		Short: "Scan a web application",
		Example: `  yawast scan https://example.com
  yawast scan https://example.com --checks 'http.*' --format sarif -o results.sarif
  yawast scan https://staging.example.com --level intrusive --fail-on medium`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := parseTarget(args[0])
			if err != nil {
				return usageErr(err)
			}
			return runScan(cmd, g, o, target, nil)
		},
	}
	f := cmd.Flags()
	commonFlags(f, o)
	f.StringArrayVarP(&o.headers, "header", "H", nil, "extra request header 'Name: value' (repeatable)")
	f.StringVar(&o.cookie, "cookie", "", "Cookie header value sent with every request")
	f.IntVar(&o.maxPages, "max-pages", engine.DefaultMaxPages, "maximum pages to crawl")
	f.DurationVar(&o.timeDelay, "time-delay", 3*time.Second, "delay requested by time-based injection payloads (whole seconds)")
	f.StringSliceVar(&o.usernames, "username", nil, "known-valid username(s), tried first by user-enumeration checks")
	f.StringVar(&o.versionData, "versions", "embedded", "current-version data: embedded, latest (download), a file path, or a URL")
	f.StringVar(&o.filesWordlist, "files-wordlist", "",
		"file names for discovery.wordlist.files instead of the embedded list: a file path or URL (enable the check with --enable)")
	f.StringVar(&o.dirsWordlist, "dirs-wordlist", "",
		"directory names for discovery.wordlist.dirs instead of the embedded list: a file path or URL (enable the check with --enable)")
	f.StringVar(&o.asnData, "asn-data", "embedded",
		"IP-to-ASN data for network owners: embedded, a file path, or a URL (iptoasn.com's ip2asn-combined.tsv.gz or yawast's compact format)")
	f.StringVar(&o.retireData, "retire", "embedded", "Retire.js vulnerable-library data: embedded, latest (download), a file path, or a URL")
	f.StringVar(&o.browser, "browser", "",
		"Chrome or Chromium executable for browser-based checks (default: found automatically)")
	f.StringVar(&o.loginUser, "login-user", "",
		"sign in as this user before crawling, through the headless browser (an authenticated scan)")
	f.StringVar(&o.loginPass, "login-password", "",
		"the password for --login-user (or set YAWAST_LOGIN_PASSWORD, which keeps it out of shell history)")
	f.StringVar(&o.loginURL, "login-url", "", "the sign-in page for --login-user (default: the target page or a usual sign-in path)")
	f.StringVar(&o.stackMode, "stack", "auto",
		"skip probes the identified technology stack rules out (thousands of .php guesses on an ASP.NET site, "+
			"Windows payloads on Linux): auto, or off to send them all")
	f.StringSliceVar(&o.assume, "assume", nil,
		"technologies the scan cannot see, such as behind a CDN: php, aspnet, java, linux, windows, mysql, ... "+
			"(or dimension:name, e.g. server:nginx)")
	f.StringVar(&o.phpPage, "php-page", "",
		"a PHP script (path or URL) for the PHP-FPM CVE-2019-11043 check, in addition to those found by crawling "+
			"(enable the check with --enable apps.php-fpm)")
	f.StringVar(&o.render, "render", "auto",
		"load client-rendered pages (JavaScript applications) in a headless browser to find their links and forms: "+
			"auto (when a page needs it and a browser is found), always, or never")
	return cmd
}

// commonFlags registers the flags shared by scan and tls.
func commonFlags(f *pflag.FlagSet, o *scanOpts) {
	f.StringSliceVar(&o.checks, "checks", nil, "check ID patterns to run, e.g. 'http.*' (default: all)")
	f.StringSliceVar(&o.tags, "tags", nil, "only run checks with one of these tags")
	f.StringSliceVar(&o.exclude, "exclude", nil, "check ID patterns to skip")
	f.StringSliceVar(&o.enable, "enable", nil,
		"opt-in check ID patterns to run; these are off by default because they send many requests (see 'yawast checks list')")
	f.StringVar(&o.level, "level", "safe", "maximum intrusiveness: passive, safe, or intrusive")
	f.StringVarP(&o.format, "format", "f", "text", "output format: "+strings.Join(output.Formats, ", "))
	f.StringVarP(&o.outFile, "output", "o", "", "write output to a file instead of stdout")
	f.StringVar(&o.failOn, "fail-on", "none", "exit 1 if any finding is at or above this severity (info, low, medium, high, critical, none)")
	f.StringVar(&o.proxy, "proxy", "", "proxy for HTTP requests: http://, https://, socks5:// (e.g. http://127.0.0.1:8080 for Burp); "+
		"TLS checks always connect directly")
	f.StringVar(&o.userAgent, "user-agent", "", "User-Agent header (default \"yawast/<version>\")")
	f.Float64Var(&o.rate, "rate", 20, "maximum requests per second (0 for unlimited)")
	f.DurationVar(&o.timeout, "timeout", 15*time.Second, "per-request timeout")
	f.DurationVar(&o.maxTime, "max-time", 0, "abort the scan after this duration (0 for no limit)")
	f.IntVar(&o.concurrency, "concurrency", 4, "number of checks run in parallel")
	f.StringVar(&o.trustStore, "trust-store", "mozilla",
		"roots for TLS certificate validation: mozilla (embedded, with distrust dates), system, or a file/URL in yawast's format")
	f.StringSliceVar(&o.dnsServers, "dns-server", nil,
		"DNS resolver(s) for the DNS checks, host[:port] (default: the system's)")
}

func usageErr(err error) error { return &ExitError{Code: ExitFailure, Err: err} }

// tlsMode configures runScan for the focused commands (yawast tls, yawast
// dns): only checks that keep runs, and the target is used as given.
type tlsMode struct {
	keep                 func(engine.Meta) bool // nil: tlsCheck
	startTLS, mailDomain string
}

func runScan(cmd *cobra.Command, g *globalOpts, o *scanOpts, target *url.URL, mode *tlsMode) error {
	level, err := engine.ParseIntrusiveness(o.level)
	if err != nil {
		return usageErr(err)
	}
	failOn, failEnabled, err := parseFailOn(o.failOn)
	if err != nil {
		return usageErr(err)
	}
	hdrs, err := parseHeaders(o.headers)
	if err != nil {
		return usageErr(err)
	}

	catalog, err := rules.Default()
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading rule catalog: %w", err)}
	}
	sel := engine.Selection{Include: o.checks, Tags: o.tags, Exclude: o.exclude, Enable: o.enable, MaxIntrusiveness: level}
	checks, skipped, err := sel.Select(engine.Registered())
	if err != nil {
		return usageErr(err)
	}
	if mode != nil {
		keep := mode.keep
		if keep == nil {
			keep = tlsCheck
		}
		checks = slices.DeleteFunc(checks, func(c engine.Check) bool { return !keep(c.Meta()) })
		skipped = slices.DeleteFunc(skipped, func(s engine.Skip) bool { return !keep(s.Meta) })
	}
	if o.loginPass == "" && o.loginUser != "" {
		o.loginPass = os.Getenv("YAWAST_LOGIN_PASSWORD")
	}
	if (o.loginUser == "") != (o.loginPass == "") || (o.loginURL != "" && o.loginUser == "") {
		return usageErr(errors.New("--login-user needs --login-password (or YAWAST_LOGIN_PASSWORD), and --login-url needs both"))
	}
	switch o.stackMode {
	case "", "auto", "off":
	default:
		return usageErr(fmt.Errorf("--stack must be auto or off, not %q", o.stackMode))
	}
	for _, a := range o.assume {
		if _, _, err := stack.ParseAssumption(a); err != nil {
			return usageErr(fmt.Errorf("--assume: %w", err))
		}
	}
	switch o.render {
	case "", "auto", "always", "never":
	default:
		return usageErr(fmt.Errorf("--render must be auto, always, or never, not %q", o.render))
	}
	if o.maxPages < 1 {
		return usageErr(errors.New("--max-pages must be at least 1"))
	}
	if o.timeDelay < time.Second {
		return usageErr(errors.New("--time-delay must be at least 1s"))
	}
	vdb, err := versions.Load(cmd.Context(), o.versionData)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading version data: %w", err)}
	}
	var filesWords, dirsWords []string
	for _, wl := range []struct {
		spec string
		dst  *[]string
	}{{o.filesWordlist, &filesWords}, {o.dirsWordlist, &dirsWords}} {
		if wl.spec == "" {
			continue
		}
		words, err := wordlist.Load(cmd.Context(), wl.spec)
		if err != nil {
			return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading wordlist: %w", err)}
		}
		*wl.dst = words
	}
	var asnDB *asn.DB
	if o.asnData != "embedded" && o.asnData != "" {
		if asnDB, err = asn.Load(cmd.Context(), o.asnData); err != nil {
			return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading ASN data: %w", err)}
		}
	}
	trust, err := truststore.Load(cmd.Context(), o.trustStore)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading trust store: %w", err)}
	}
	retireRepo, err := retire.Load(cmd.Context(), o.retireData)
	if err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("loading retire.js data: %w", err)}
	}
	if len(checks) == 0 {
		return usageErr(errors.New("no checks selected"))
	}

	hopts := httpx.DefaultOptions()
	hopts.UserAgent = "yawast/" + version.String()
	if o.userAgent != "" {
		hopts.UserAgent = o.userAgent
	}
	hopts.Proxy = o.proxy
	hopts.Timeout = o.timeout
	hopts.RequestsPerSecond = o.rate
	hopts.Headers = hdrs
	hopts.Cookie = o.cookie
	client, err := httpx.New(hopts)
	if err != nil {
		return usageErr(err)
	}

	out := cmd.OutOrStdout()
	if o.outFile != "" {
		fh, err := os.Create(o.outFile)
		if err != nil {
			return &ExitError{Code: ExitFailure, Err: err}
		}
		defer fh.Close()
		out = fh
	}
	writer, err := output.New(o.format, out)
	if err != nil {
		return usageErr(err)
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if o.maxTime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.maxTime)
		defer cancel()
	}

	settings := engine.Settings{
		TimeDelay:    o.timeDelay,
		Usernames:    o.usernames,
		Versions:     vdb,
		Retire:       retireRepo,
		MaxPages:     o.maxPages,
		FileWordlist: filesWords,
		DirWordlist:  dirsWords,
		DNS:          dnsx.New(o.dnsServers),
		ASN:          asnDB,
		TrustStore:   trust,
		Browser:      o.browser,
		Render:       o.render,
		PHPPage:      o.phpPage,
		Stack:        o.stackMode,
		Assume:       o.assume,
	}
	if o.loginUser != "" {
		settings.Login = &engine.Login{URL: o.loginURL, User: o.loginUser, Password: o.loginPass}
	}
	pool := browser.NewPool(engine.BrowserConfig(client, o.browser))
	defer pool.Close()
	settings.Browsers = pool
	if mode != nil {
		settings.StartTLS, settings.MailDomain = mode.startTLS, mode.mailDomain
	}
	// Scan the URL the site is served from (after its http-to-https and www
	// redirects), as yawast-ng did; yawast tls targets are used as given.
	var redirect *engine.TargetRedirect
	if mode == nil {
		target, redirect = engine.ResolveTarget(ctx, client, target)
	}
	explicit := map[string]bool{}
	for _, c := range checks {
		if id := c.Meta().ID; sel.Explicit(id) {
			explicit[id] = true
		}
	}
	rep, runErr := engine.Run(ctx, engine.Config{
		Explicit:       explicit,
		TargetRedirect: redirect,
		Target:         target,
		Checks:         checks,
		Skipped:        skipped,
		Level:          level,
		Settings:       settings,
		Concurrency:    o.concurrency,
		HTTP:           client,
		Catalog:        catalog,
		Tool:           finding.Tool{Name: "yawast", Version: version.String()},
		Observer:       writer,
		Log:            g.logger(cmd.ErrOrStderr()),
	})
	// Always write what we have, even for an interrupted scan.
	if err := writer.Finish(rep); err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("writing output: %w", err)}
	}
	if runErr != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("scan aborted: %w", runErr)}
	}
	if failEnabled {
		for _, f := range rep.Findings {
			if f.Severity >= failOn {
				return &ExitError{Code: ExitFindings}
			}
		}
	}
	return nil
}

func parseTarget(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid target %q: scheme must be http or https", raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid target %q: missing host", raw)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func parseFailOn(v string) (finding.Severity, bool, error) {
	if strings.EqualFold(v, "none") || v == "" {
		return 0, false, nil
	}
	s, err := finding.ParseSeverity(v)
	return s, err == nil, err
}

func parseHeaders(raw []string) (http.Header, error) {
	h := http.Header{}
	for _, r := range raw {
		name, value, ok := strings.Cut(r, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("invalid header %q: want 'Name: value'", r)
		}
		h.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return h, nil
}
