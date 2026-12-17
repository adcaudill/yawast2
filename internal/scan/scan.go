package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/asn"
	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/compliance"
	"github.com/adcaudill/yawast2/internal/datafile"
	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/retire"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/internal/version"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Request is a scan to run.
type Request struct {
	Mode   Mode
	Target string // a URL (web), host:port (tls), or domain (dns)
	// Selection, as for --checks, --tags, --exclude, --enable, and --level.
	Checks, Tags, Exclude, Enable []string
	Level                         string
	Options                       Values
	// Auth is the accounts to sign in as, from a configuration file's
	// auth section or an MCP server's operator; the --login-* options
	// describe accounts too, and can't be given with it.
	Auth *auth.Config
	Log  *slog.Logger
	// Triage, if set, marks findings as suppressed (ignore rules) or as
	// new or unchanged (a baseline); see internal/triage.
	Triage func(*finding.Finding)
	// PreviousTicketKeys and PreviousAt are a baseline report's session
	// ticket key names, by address, and when it finished.
	PreviousTicketKeys map[string]string
	PreviousAt         time.Time
}

// Policy limits what a request may do; the MCP server's command line sets
// it. The zero Policy allows everything.
type Policy struct {
	// MaxLevel caps --level; nil means no cap.
	MaxLevel *engine.Intrusiveness
	// Allow lists the targets that may be scanned: host name patterns
	// (path.Match syntax, such as "*.staging.example.com"), and IP networks
	// in CIDR notation. Empty allows any target.
	Allow []string
}

// Allows reports whether host (a name or IP address) may be scanned.
func (p Policy) Allows(host string) bool {
	if len(p.Allow) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	ip := net.ParseIP(host)
	for _, pat := range p.Allow {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if _, network, err := net.ParseCIDR(pat); err == nil {
			if ip != nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if ok, _ := path.Match(pat, host); ok {
			return true
		}
	}
	return false
}

// creationBudget is how many records one endpoint may make in a scan (see
// httpx.Options.CreationBudget); --destructive lifts it.
const creationBudget = 25

// Plan is a prepared scan.
type Plan struct {
	Config   engine.Config
	deadline time.Time
	pool     *browser.Pool
	trace    *os.File // --trace's file
	// mx are yawast mail's scans of the domain's MX hosts, run after the
	// domain's, with notes about which were scanned.
	mx    []mxPart
	notes []string
	// compliance is the scheme to frame the report by (--compliance).
	compliance *rules.Scheme
	// tlsHosts runs tlsHostChecks against the application's other hosts
	// after the scan (--tls-hosts all).
	tlsHosts      bool
	tlsHostChecks []engine.Check
}

// CheckCount returns how many checks the plan runs, across its parts.
func (p *Plan) CheckCount() int {
	n := len(p.Config.Checks)
	if p.tlsHosts {
		n += len(p.tlsHostChecks) // at least once more
	}
	for _, part := range p.mx {
		n += len(part.cfg.Checks)
	}
	return n
}

// Close releases the plan's resources (the headless browser).
func (p *Plan) Close() {
	if in := p.Config.Settings.Inbox; in != nil {
		in.Close()
	}
	if p.pool != nil {
		p.pool.Close()
	}
	if p.trace != nil {
		_ = p.trace.Close()
	}
}

// Run runs the scan, sending events to obs (which may be nil).
func (p *Plan) Run(ctx context.Context, obs engine.Observer) (*finding.Report, error) {
	if !p.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, p.deadline)
		defer cancel()
	}
	var rep *finding.Report
	var err error
	switch {
	case p.Config.Settings.MailDomain != "" && (len(p.mx) > 0 || len(p.notes) > 0):
		rep, err = p.runMail(ctx, obs)
	case p.tlsHosts:
		cfg := p.Config
		filter := &eventFilter{obs: obs}
		cfg.Observer = filter
		rep, err = engine.Run(ctx, cfg)
		if rep != nil && err == nil {
			err = p.runTLSHosts(ctx, obs, rep)
		}
		addNotes(rep, p.notes)
		finishEvent(obs, rep)
	default:
		cfg := p.Config
		cfg.Observer = obs
		rep, err = engine.Run(ctx, cfg)
		addNotes(rep, p.notes)
	}
	if rep != nil && p.compliance != nil {
		rep.Compliance = compliance.Build(rep, p.compliance, checkRules())
	}
	return rep, err
}

// checkRules maps each registered check to the rules it can report.
func checkRules() map[string][]string {
	out := map[string][]string{}
	for _, c := range engine.Registered() {
		m := c.Meta()
		out[m.ID] = m.Rules
	}
	return out
}

// Prepare validates a request and builds its plan: it parses the target,
// selects checks, loads data, and (for websites) follows the target's
// redirects. The caller must Close the plan.
func Prepare(ctx context.Context, req Request, pol Policy) (*Plan, error) {
	v := Values{}.Merge(req.Options)
	if err := v.validate(); err != nil {
		return nil, err
	}
	mode := req.Mode
	if mode == "" {
		mode = Web
	}
	target, err := ParseTarget(mode, req.Target, v.String("starttls"))
	if err != nil {
		return nil, err
	}
	var detected string
	if mode == TLS && v.String("starttls") == "" {
		if proto, how := detectSTARTTLS(ctx, target); proto != "" {
			v["starttls"] = proto
			if target, err = ParseTarget(mode, req.Target, proto); err != nil {
				return nil, err
			}
			detected = "the service speaks " + proto + " before TLS, as " + how + " showed, so its STARTTLS was used " +
				"(--starttls chooses the protocol)"
		}
	}
	if !pol.Allows(target.Hostname()) {
		return nil, fmt.Errorf("target %s is not allowed (allowed: %s)", target.Hostname(), strings.Join(pol.Allow, ", "))
	}

	// A target on this machine needs no rate limit: nothing else shares
	// the server. (Only the target decides this, not --profile, which an
	// MCP client may set while the rate is the operator's.) Settings given
	// explicitly win.
	var notes []string
	if mode == Web && loopback(target.Hostname()) {
		if _, set := v["rate"]; !set {
			v["rate"] = 0.0
			notes = append(notes, "the target is on this machine, so requests were sent without a rate limit (set --rate to limit them)")
		}
		if _, set := v["concurrency"]; !set && v.String("profile") == "app" {
			v["concurrency"] = 8
		}
	}

	levelName := req.Level
	if levelName == "" {
		levelName = "safe"
	}
	level, err := engine.ParseIntrusiveness(levelName)
	if err != nil {
		return nil, err
	}
	if pol.MaxLevel != nil && level > *pol.MaxLevel {
		return nil, fmt.Errorf("level %s is above this server's maximum, %s", level, *pol.MaxLevel)
	}

	sel := engine.Selection{Include: req.Checks, Tags: req.Tags, Exclude: req.Exclude, Enable: req.Enable, MaxIntrusiveness: level}
	checks, skipped, err := sel.Select(engine.Registered())
	if err != nil {
		return nil, err
	}
	var mxChecks []engine.Check
	if mode == Mail {
		for _, c := range checks {
			if MXCheck(c.Meta()) {
				mxChecks = append(mxChecks, c)
			}
		}
	}
	keep := modeChecks(mode)
	if mode == Mail {
		keep = func(m engine.Meta) bool { return MailDomainCheck(m) || MXCheck(m) } // skips are reported once
	}
	skipped = slices.DeleteFunc(skipped, func(s engine.Skip) bool { return !keep(s.Meta) })
	keep = modeChecks(mode)
	checks = slices.DeleteFunc(checks, func(c engine.Check) bool { return !keep(c.Meta()) })
	if len(checks) == 0 && len(mxChecks) == 0 {
		return nil, errors.New("no checks selected")
	}
	// The app profile tests the application, not how it is deployed.
	if mode == Web && v.String("profile") == "app" {
		n := len(checks)
		checks = slices.DeleteFunc(checks, func(c engine.Check) bool {
			m := c.Meta()
			return !sel.Explicit(m.ID) && slices.ContainsFunc(m.Tags, func(t string) bool { return appProfileSkips[t] })
		})
		skipped = slices.DeleteFunc(skipped, func(s engine.Skip) bool {
			return slices.ContainsFunc(s.Meta.Tags, func(t string) bool { return appProfileSkips[t] })
		})
		notes = append(notes, fmt.Sprintf("--profile app: %d deployment checks (TLS, DNS, HTTPS and HSTS, server banners, "+
			"proxies and caches) and deployment findings were left out; scan a deployed environment for those", n-len(checks)))
	}
	// Required checks (fetching the target) always run in their mode: the
	// others depend on them, so --checks 'http.*' alone would find nothing.
	for _, c := range engine.Registered() {
		m := c.Meta()
		if m.Required && keep(m) && !matchAny(req.Exclude, m.ID) &&
			!slices.ContainsFunc(checks, func(x engine.Check) bool { return x.Meta().ID == m.ID }) {
			checks = append(checks, c)
		}
	}
	// The target request's parameters are injection points whenever an
	// injection check runs, even when it was selected alone.
	if mode == Web && slices.ContainsFunc(checks, func(c engine.Check) bool { return slices.Contains(c.Meta().Tags, "injection") }) &&
		!slices.ContainsFunc(checks, func(c engine.Check) bool { return c.Meta().ID == "discovery.target" }) &&
		!matchAny(req.Exclude, "discovery.target") {
		for _, c := range engine.Registered() {
			if c.Meta().ID == "discovery.target" {
				checks = append(checks, c)
			}
		}
	}

	settings, hopts, err := settingsFrom(ctx, v, mode, req.Auth)
	if err != nil {
		return nil, err
	}
	if mode == DNS || mode == Mail {
		settings.MailDomain = target.Hostname() // the domain given, not its registrable domain
	}
	if len(pol.Allow) > 0 {
		settings.AllowHost = pol.Allows
	}
	settings.PreviousTicketKeys, settings.PreviousAt = req.PreviousTicketKeys, req.PreviousAt
	if mode == Web {
		scope, err := httpx.NewScope(target.Hostname(), v.Strings("include-url"), v.Strings("exclude-url"))
		if err != nil {
			return nil, err
		}
		if !scope.Allows(target) {
			return nil, fmt.Errorf("the target %s is outside --include-url/--exclude-url", target)
		}
		hopts.Scope = scope
	}
	if hopts.ClientCert != nil {
		// The certificate names its holder: it goes to the target and the
		// hosts named for it, not to every host a page loads from.
		hosts := append([]string{strings.ToLower(target.Hostname())}, v.Strings("client-cert-host")...)
		hopts.ClientCertFor = func(h string) bool {
			for _, want := range hosts {
				want = strings.ToLower(strings.TrimSpace(want))
				if h == want || (strings.HasPrefix(want, "*.") && strings.HasSuffix(h, want[1:])) {
					return true
				}
			}
			return false
		}
		if p := httpx.ClientCertProblem(hopts.ClientCert, time.Now()); p != "" {
			notes = append(notes, p+"; servers will likely refuse it")
		}
	}
	// Sign-out links are held from the signed-in session whatever the
	// level (as the safety filter holds them, even with --destructive).
	hopts.SignsOut = func(method string, u *url.URL) bool {
		return inject.HazardOf(method, u, inject.Signals{}).SignOut
	}
	// The backstop for links that change the site (deleting, deactivating,
	// installing), whichever check follows one: a GET's URL alone says so.
	if !v.Bool("destructive") {
		hopts.Harmful = func(method string, u *url.URL) bool {
			return (method == http.MethodGet || method == http.MethodHead) && inject.HazardOf(method, u, inject.Signals{}).Found()
		}
	}
	hopts.HealthURL = target.String()
	if !v.Bool("destructive") {
		hopts.SpareViewLimited = true
		hopts.CreationBudget = creationBudget
	}
	var traceFile *os.File
	if path := v.String("trace"); path != "" {
		f, err := os.Create(path) //nolint:gosec // the operator names the file (--trace), as -o
		if err != nil {
			return nil, fmt.Errorf("--trace: %w", err)
		}
		traceFile, hopts.Trace = f, f
	}
	client, err := httpx.New(hopts)
	if err != nil {
		return nil, err
	}
	catalog, err := rules.Default()
	if err != nil {
		return nil, fmt.Errorf("loading rule catalog: %w", err)
	}

	plan := &Plan{trace: traceFile}
	if id := v.String("compliance"); id != "" {
		s, ok := catalog.Scheme(id)
		if !ok {
			return nil, fmt.Errorf("unknown compliance scheme %q (known: %s)", id, strings.Join(catalog.Schemes(), ", "))
		}
		plan.compliance = s
	}
	if d := v.Duration("max-time"); d > 0 {
		plan.deadline = time.Now().Add(d)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, plan.deadline)
		defer cancel()
	}
	// Scan the URL the site is served from (after its http-to-https and www
	// redirects), as yawast-ng did. A request with a method or body keeps its
	// path and query; only the scheme and host follow the redirects.
	var redirect *engine.TargetRedirect
	if mode == Web {
		if d := v.Duration("wait"); d > 0 {
			if err := waitFor(ctx, client, target, d); err != nil {
				return nil, err
			}
		}
		resolved, rec := engine.ResolveTarget(ctx, client, target)
		if !pol.Allows(resolved.Hostname()) {
			resolved, rec = target, nil // not followed off the allowed targets
		}
		if settings.Request != nil || len(settings.Params) > 0 {
			kept := *target
			kept.Scheme, kept.Host = resolved.Scheme, resolved.Host
			resolved = &kept
		}
		target, redirect = resolved, rec
	}

	plan.pool = browser.NewPool(engine.BrowserConfig(client, v.String("browser")))
	settings.Browsers = plan.pool
	explicit := map[string]bool{}
	for _, c := range checks {
		if id := c.Meta().ID; sel.Explicit(id) {
			explicit[id] = true
		}
	}
	log := req.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if v.Int("max-mx") < 1 {
		return nil, errors.New("--max-mx must be at least 1")
	}
	plan.Config = engine.Config{
		Explicit:       explicit,
		TargetRedirect: redirect,
		Target:         target,
		Checks:         checks,
		Skipped:        skipped,
		Level:          level,
		Settings:       settings,
		Concurrency:    v.Int("concurrency"),
		HTTP:           client,
		Catalog:        catalog,
		Tool:           finding.Tool{Name: "yawast", Version: version.String()},
		Log:            log,
		Triage:         req.Triage,
	}
	if mode == Web && v.String("profile") == "app" {
		plan.Config.DropRuleTags = []string{"deployment"}
	}
	if mode == Web && v.String("tls-hosts") == "all" {
		for _, c := range checks {
			if TLSHostCheck(c.Meta()) {
				plan.tlsHostChecks = append(plan.tlsHostChecks, c)
			}
		}
		plan.tlsHosts = len(plan.tlsHostChecks) > 0
	}
	plan.notes = append(plan.notes, notes...)
	if detected != "" {
		plan.notes = append(plan.notes, detected)
	}
	if mode == Mail && len(mxChecks) > 0 {
		prepareMX(ctx, plan, mxChecks, v, pol, settings.MailDomain)
		if len(checks) == 0 && len(plan.mx) == 0 {
			plan.Close()
			return nil, errors.New("the selected checks run on MX hosts, and none can be scanned")
		}
	}
	return plan, nil
}

func matchAny(patterns []string, id string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, id); ok {
			return true
		}
	}
	return false
}

// settingsFrom builds the engine settings and HTTP options from the
// option values. Each option is read here.
func settingsFrom(ctx context.Context, v Values, mode Mode, auths *auth.Config) (engine.Settings, httpx.Options, error) {
	var s engine.Settings
	hopts := httpx.DefaultOptions()
	hdrs, err := parseHeaders(v.Strings("header"))
	if err != nil {
		return s, hopts, err
	}
	hopts.UserAgent = version.UserAgent()
	if ua := v.String("user-agent"); ua != "" {
		hopts.UserAgent = ua
	}
	hopts.Proxy = v.String("proxy")
	if p := hopts.Proxy; p != "" && !strings.Contains(p, "://") {
		hopts.Proxy = "http://" + p // host:port, as yawast-ng took it
	}
	if path := v.String("client-cert"); path != "" {
		pw := v.String("client-cert-password")
		if pw == "" {
			pw = os.Getenv("YAWAST_CLIENT_CERT_PASSWORD")
		}
		if hopts.ClientCert, err = httpx.LoadClientCert(path, v.String("client-key"), pw); err != nil {
			return s, hopts, fmt.Errorf("--client-cert: %w", err)
		}
	}
	hopts.Timeout = v.Duration("timeout")
	hopts.RequestsPerSecond = v.Float("rate")
	hopts.Headers = hdrs
	hopts.Cookie = v.String("cookie")

	accounts, err := accountsFrom(v, mode, auths)
	if err != nil {
		return s, hopts, err
	}
	s.Auth = accounts
	if accounts != nil {
		for _, a := range accounts.Accounts {
			hopts.Secrets = append(hopts.Secrets, a.Secrets()...)
		}
	}
	for _, a := range v.Strings("assume") {
		if _, _, err := stack.ParseAssumption(a); err != nil {
			return s, hopts, fmt.Errorf("--assume: %w", err)
		}
	}
	if v.Int("max-pages") < 1 {
		return s, hopts, errors.New("--max-pages must be at least 1")
	}
	if v.Duration("time-delay") < time.Second {
		return s, hopts, errors.New("--time-delay must be at least 1s")
	}
	if v.Int("concurrency") < 1 {
		return s, hopts, errors.New("--concurrency must be at least 1")
	}
	if r, err := targetRequest(v); err != nil {
		return s, hopts, err
	} else {
		s.Request = r
	}

	vdb, err := versions.Load(ctx, v.String("versions"))
	if err != nil {
		return s, hopts, fmt.Errorf("loading version data: %w", err)
	}
	for _, wl := range []struct {
		name string
		dst  *[]string
	}{{"files-wordlist", &s.FileWordlist}, {"dirs-wordlist", &s.DirWordlist}} {
		if spec := v.String(wl.name); spec != "" {
			if *wl.dst, err = wordlist.Load(ctx, spec); err != nil {
				return s, hopts, fmt.Errorf("loading wordlist: %w", err)
			}
		}
	}
	for _, spec := range v.Strings("openapi") {
		b, err := datafile.Read(ctx, spec, maxAPIDoc)
		if err != nil {
			return s, hopts, fmt.Errorf("reading --openapi %s: %w", spec, err)
		}
		s.APIDocs = append(s.APIDocs, engine.APIDoc{Source: spec, Body: b})
	}
	for _, spec := range v.Strings("wsdl") {
		b, err := datafile.Read(ctx, spec, maxAPIDoc)
		if err != nil {
			return s, hopts, fmt.Errorf("reading --wsdl %s: %w", spec, err)
		}
		s.WSDLDocs = append(s.WSDLDocs, engine.APIDoc{Source: spec, Body: b})
	}
	if spec := v.String("graphql-schema"); spec != "" {
		if s.GraphQLSchema, err = datafile.Read(ctx, spec, maxAPIDoc); err != nil {
			return s, hopts, fmt.Errorf("reading --graphql-schema: %w", err)
		}
	}
	s.GraphQLURL = v.String("graphql-url")
	s.MCPServers, s.MCPExcludeTools = v.Strings("mcp"), v.Strings("mcp-exclude-tools")
	s.GRPCServers, s.GRPCExcludeMethods = v.Strings("grpc"), v.Strings("grpc-exclude-methods")
	s.JSONRPCServers, s.JSONRPCExcludeMethods = v.Strings("jsonrpc"), v.Strings("jsonrpc-exclude-methods")
	if specs := v.Strings("grpc-proto"); len(specs) > 0 {
		var protos []string
		for _, spec := range specs {
			if strings.HasSuffix(strings.ToLower(spec), ".proto") {
				protos = append(protos, spec)
				continue
			}
			b, err := datafile.Read(ctx, spec, maxAPIDoc)
			if err != nil {
				return s, hopts, fmt.Errorf("reading --grpc-proto %s: %w", spec, err)
			}
			fds, err := grpcx.ParseDescriptorSet(b)
			if err != nil {
				return s, hopts, fmt.Errorf("--grpc-proto %s: %w", spec, err)
			}
			s.GRPCFiles = append(s.GRPCFiles, fds...)
		}
		if len(protos) > 0 {
			fds, err := grpcx.CompileProtos(ctx, protos)
			if err != nil {
				return s, hopts, fmt.Errorf("--grpc-proto: %w", err)
			}
			s.GRPCFiles = append(s.GRPCFiles, fds...)
		}
		if _, err := grpcx.FromFiles(s.GRPCFiles); err != nil {
			return s, hopts, fmt.Errorf("--grpc-proto: %w", err)
		}
	}
	if spec := v.String("asn-data"); spec != "embedded" && spec != "" {
		if s.ASN, err = asn.Load(ctx, spec); err != nil {
			return s, hopts, fmt.Errorf("loading ASN data: %w", err)
		}
	}
	if specs := v.Strings("debian-weak-keys"); len(specs) > 0 {
		var lists [][]byte
		for _, spec := range specs {
			b, err := datafile.Read(ctx, spec, 16<<20)
			if err != nil {
				return s, hopts, fmt.Errorf("--debian-weak-keys: %w", err)
			}
			lists = append(lists, b)
		}
		if s.DebianWeakKeys, err = tlsx.ParseWeakKeys(lists...); err != nil {
			return s, hopts, fmt.Errorf("--debian-weak-keys: %w", err)
		}
	}
	s.CTWatch = v.Bool("ct-watch")
	s.Compliance = v.String("compliance")
	s.IdleTimeout = v.Duration("idle-timeout")
	if s.TrustStore, err = truststore.Load(ctx, v.String("trust-store")); err != nil {
		return s, hopts, fmt.Errorf("loading trust store: %w", err)
	}
	if s.Retire, err = retire.Load(ctx, v.String("retire")); err != nil {
		return s, hopts, fmt.Errorf("loading retire.js data: %w", err)
	}

	s.TimeDelay = v.Duration("time-delay")
	if server := v.String("oob"); server != "" {
		token := v.String("oob-token")
		if token == "" {
			token = os.Getenv("YAWAST_OOB_TOKEN")
		}
		client, err := oob.Register(ctx, server, token, nil)
		if err != nil {
			return s, hopts, fmt.Errorf("--oob: registering with the interactsh server: %w", err)
		}
		if d := v.String("oob-domain"); d != "" {
			client.SetDomain(d)
		}
		s.OOB = oob.NewSession(client, 0)
		s.OOBWait = v.Duration("oob-wait")
	}
	if s.Auth != nil && s.Auth.Inbox != nil {
		if s.Inbox, err = inbox.New(s.Auth.Inbox, s.OOB); err != nil {
			return s, hopts, fmt.Errorf("inbox: %w", err)
		}
		hopts.Secrets = append(hopts.Secrets, s.Auth.Inbox.Secrets()...)
	}
	s.Usernames = v.Strings("username")
	s.Versions = vdb
	s.MaxPages = v.Int("max-pages")
	s.DNS = dnsx.New(v.Strings("dns-server"))
	s.Browser = v.String("browser")
	s.Render = v.String("render")
	s.PHPPage = v.String("php-page")
	s.Stack = v.String("stack")
	s.Assume = v.Strings("assume")
	s.Params = v.Strings("param")
	s.Destructive = v.Bool("destructive")
	s.DKIMSelectors = v.Strings("dkim-selector")
	if mode == TLS {
		s.StartTLS, s.MailDomain = v.String("starttls"), v.String("mail-domain")
	}
	return s, hopts, nil
}

// targetRequest reads --method, --data, and --content-type.
func targetRequest(v Values) (*engine.TargetRequest, error) {
	method, data, ct := strings.ToUpper(v.String("method")), v.String("data"), v.String("content-type")
	if method == "" && data == "" && ct == "" {
		return nil, nil
	}
	if ct != "" && data == "" {
		return nil, errors.New("--content-type needs --data")
	}
	if method == "" {
		method = "GET"
		if data != "" {
			method = "POST"
		}
	}
	for _, c := range method {
		if c < 'A' || c > 'Z' {
			return nil, fmt.Errorf("invalid --method %q", method)
		}
	}
	if data != "" && ct == "" {
		ct = "application/x-www-form-urlencoded"
		if t := strings.TrimSpace(data); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			ct = "application/json"
		}
	}
	return &engine.TargetRequest{Method: method, ContentType: ct, Body: data}, nil
}

// validHeaderName reports an RFC 9110 token: a header name.
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !letter && !strings.ContainsRune("!#$%&'*+-.^_`|~", c) {
			return false
		}
	}
	return true
}

func parseHeaders(raw []string) (http.Header, error) {
	h := http.Header{}
	for _, r := range raw {
		name, value, ok := strings.Cut(r, ":")
		name = strings.TrimSpace(name)
		if !ok || !validHeaderName(name) {
			// yawast-ng took Name=Value; accept it when what precedes the
			// "=" is a header name (X-Key=a:b).
			n, v, eq := strings.Cut(r, "=")
			if !eq || !validHeaderName(strings.TrimSpace(n)) {
				return nil, fmt.Errorf("invalid header %q: want 'Name: value'", r)
			}
			name, value = strings.TrimSpace(n), v
		}
		h.Add(name, strings.TrimSpace(value))
	}
	return h, nil
}

// waitInterval is how often --wait retries the target.
var waitInterval = 2 * time.Second

// waitFor requests the target until it answers (any HTTP response) or d
// passes: CI often starts the application just before the scan.
func waitFor(ctx context.Context, c *httpx.Client, target *url.URL, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	last := context.DeadlineExceeded
	for {
		_, err := c.Get(ctx, target.String())
		if err == nil {
			return nil
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			last = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the target did not answer within --wait %s: %w", d, last)
		case <-time.After(waitInterval):
		}
	}
}

// appProfileSkips are the check tags the app profile leaves out.
var appProfileSkips = map[string]bool{"tls": true, "dns": true, "mail": true, "deployment": true}

// loopback reports whether host is this machine.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// maxAPIDoc bounds an API description read from a file or URL.
const maxAPIDoc = 32 << 20

// modeChecks returns the filter for mode's checks.
func modeChecks(mode Mode) func(engine.Meta) bool {
	switch mode {
	case TLS:
		return TLSCheck
	case DNS:
		return DNSCheck
	case Mail:
		return MailDomainCheck
	case SSH:
		return SSHCheck
	}
	return WebCheck
}

// Runs reports whether a check runs in mode (for listing checks).
func Runs(mode Mode, m engine.Meta) bool { return modeChecks(mode)(m) }

// WebCheck keeps the checks yawast scan runs: all but those that test mail
// servers and mail client endpoints (yawast mail).
func WebCheck(m engine.Meta) bool {
	return !slices.Contains(m.Tags, "smtp") && !slices.Contains(m.Tags, "mail-client") && !slices.Contains(m.Tags, "ssh")
}

// SSHCheck keeps the checks yawast ssh runs: those tagged ssh.
func SSHCheck(m engine.Meta) bool { return slices.Contains(m.Tags, "ssh") }

// TLSCheck keeps the checks yawast tls runs: TLS and mail checks (for SMTP
// services), without those that test the HTTP side or mail client
// endpoints.
func TLSCheck(m engine.Meta) bool {
	return (slices.Contains(m.Tags, "tls") || slices.Contains(m.Tags, "mail")) && !slices.Contains(m.Tags, "http") &&
		!slices.Contains(m.Tags, "mail-client")
}

// MailDomainCheck keeps the checks yawast mail runs against the domain
// itself: the mail checks that read DNS or connect to the domain's client
// endpoints, and DNSSEC.
func MailDomainCheck(m engine.Meta) bool {
	return (slices.Contains(m.Tags, "mail") && !slices.Contains(m.Tags, "smtp")) || m.ID == "dns.dnssec"
}

// DNSCheck keeps the DNS checks, without the TLS checks that also read DNS
// (tls.dane needs a TLS connection to compare with).
func DNSCheck(m engine.Meta) bool {
	return slices.Contains(m.Tags, "dns") && !strings.HasPrefix(m.ID, "tls.")
}

// ParseTarget reads a target for mode.
func ParseTarget(mode Mode, raw, startTLS string) (*url.URL, error) {
	switch mode {
	case TLS:
		return parseTLSTarget(raw, startTLS)
	case DNS, Mail:
		return parseDomain(raw)
	case SSH:
		return parseSSHTarget(raw)
	case Web, "":
		return parseURL(raw)
	}
	return nil, fmt.Errorf("unknown scan mode %q (web, tls, dns, mail, or ssh)", mode)
}

// parseSSHTarget parses host[:port] into ssh://host:port (port 22 by
// default).
func parseSSHTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "ssh://"))
	if raw == "" || strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@") {
		return nil, fmt.Errorf("invalid target %q: give host or host:port", raw)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = strings.Trim(raw, "[]"), "22"
	}
	if host == "" {
		return nil, fmt.Errorf("invalid target %q: missing host", raw)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("invalid target %q: bad port", raw)
	}
	return &url.URL{Scheme: "ssh", Host: net.JoinHostPort(host, port)}, nil
}

func parseURL(raw string) (*url.URL, error) {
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

// parseTLSTarget parses host:port into a target URL: tls://host:port for
// direct TLS, or proto://host:port with STARTTLS (the port defaulting to the
// protocol's).
func parseTLSTarget(raw, proto string) (*url.URL, error) {
	if strings.Contains(raw, "://") {
		return nil, fmt.Errorf("invalid target %q: give host:port, not a URL", raw)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		if proto == "" {
			return nil, fmt.Errorf("invalid target %q: give host:port (the port is required without --starttls)", raw)
		}
		host, port = strings.Trim(raw, "[]"), starttls.Protocols[proto]
	}
	scheme := "tls"
	if proto != "" {
		if _, ok := starttls.Protocols[proto]; !ok {
			return nil, fmt.Errorf("unknown --starttls protocol %q: use one of %s", proto, strings.Join(starttls.Names(), ", "))
		}
		scheme = proto
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("invalid target %q", raw)
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}, nil
}

// parseDomain accepts a domain name (or a URL, whose host is used).
func parseDomain(raw string) (*url.URL, error) {
	host := strings.TrimSpace(raw)
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil {
			return nil, fmt.Errorf("invalid domain %q", raw)
		}
		host = u.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, "/:@ ") || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return nil, fmt.Errorf("invalid domain %q: give a domain name, such as example.com", raw)
	}
	// The DNS checks read the host name from the target URL.
	return &url.URL{Scheme: "https", Host: host, Path: "/"}, nil
}

// loginOptions are the options that describe accounts (auth.Legacy).
var loginOptions = []string{"login-user", "login-password", "login-user2", "login-password2", "login-url",
	"login-check-url", "logged-in-match", "logged-out-match", "login-1password", "login-1password2"}

// accountsFrom returns the accounts to sign in as: given (a configuration
// file's auth section), or described by the --login-* options, whose
// passwords may come from YAWAST_LOGIN_PASSWORD and YAWAST_LOGIN_PASSWORD2.
func accountsFrom(v Values, mode Mode, given *auth.Config) (*auth.Config, error) {
	if !given.Empty() {
		for _, name := range loginOptions {
			if v.String(name) != "" {
				return nil, fmt.Errorf("--%s can't be used with an auth section: give every account there", name)
			}
		}
		if mode != Web {
			return nil, errors.New("accounts (an auth section) are for website scans")
		}
		if err := given.Validate(); err != nil {
			return nil, err
		}
		return given, nil
	}
	o := auth.LegacyOptions{
		User: v.String("login-user"), Password: v.String("login-password"), URL: v.String("login-url"),
		CheckURL: v.String("login-check-url"), LoggedIn: v.String("logged-in-match"), LoggedOut: v.String("logged-out-match"),
		User2: v.String("login-user2"), Password2: v.String("login-password2"),
		OnePassword: v.String("login-1password"), OnePassword2: v.String("login-1password2"),
	}
	if o.Password == "" && o.User != "" && o.OnePassword == "" {
		o.Password = os.Getenv("YAWAST_LOGIN_PASSWORD")
	}
	if o.Password2 == "" && o.User2 != "" && o.OnePassword2 == "" {
		o.Password2 = os.Getenv("YAWAST_LOGIN_PASSWORD2")
	}
	c, err := auth.Legacy(o)
	// An auth section with only an inbox (for checks that read email,
	// such as email header injection): the --login-* accounts, if any,
	// read it too.
	if err == nil && given != nil && given.Inbox != nil {
		if mode != Web {
			return nil, errors.New("an inbox (an auth section) is for website scans")
		}
		if c == nil {
			c = &auth.Config{}
		}
		c.Inbox = given.Inbox
		if err := c.Validate(); err != nil {
			return nil, err
		}
	}
	return c, err
}

// detectSTARTTLS connects to a yawast tls target given without --starttls
// and works out whether, and which, STARTTLS it needs
// (starttls.Detect). Direct TLS ports aren't probed.
func detectSTARTTLS(ctx context.Context, target *url.URL) (proto, how string) {
	if !starttls.NeedsDetect(target.Port()) {
		return "", ""
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", target.Host)
	if err != nil {
		return "", "" // the checks report an unreachable target
	}
	defer func() { _ = conn.Close() }()
	return starttls.Detect(dctx, conn, target.Port())
}
