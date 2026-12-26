package engine

import (
	"google.golang.org/protobuf/types/descriptorpb"

	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/url"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/asn"
	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/retire"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TargetRequest is the request to the target that the scan tests.
type TargetRequest struct {
	Method      string
	ContentType string
	Body        string
}

// Observer receives events as the scan progresses (for streaming output).
// OnEvent may be called concurrently.
type Observer interface {
	OnEvent(finding.Event)
}

// Settings are scan-wide options that checks may consult.
type Settings struct {
	// OOB is the out-of-band session (--oob): payload hosts on an
	// interactsh server, whose interactions become findings. Nil when the
	// scan has none: checks then leave out their out-of-band payloads.
	OOB *oob.Session
	// OOBWait is how long the scan keeps polling for interactions after its
	// checks are done (10s when zero).
	OOBWait time.Duration
	// TimeDelay is the delay requested by time-based payloads (SLEEP,
	// sleep, WAITFOR). Longer delays are more reliable on slow or jittery
	// targets. Default 3s; rounded to whole seconds by most checks.
	TimeDelay time.Duration
	// Usernames are account names known to exist on the target, tried first
	// by user-enumeration checks.
	Usernames []string
	// Versions is the current-software-version data. Nil means the snapshot
	// embedded in the binary.
	Versions *versions.DB
	// Retire is the Retire.js vulnerable-library repository. Nil means the
	// snapshot embedded in the binary.
	Retire *retire.Repo
	// MaxPages is the crawler's page budget. Default DefaultMaxPages.
	MaxPages int
	// APIDocs are OpenAPI documents given with --openapi (files or URLs),
	// read for the target whatever servers they name.
	APIDocs []APIDoc
	// WSDLDocs are WSDL documents given with --wsdl (files or URLs), read
	// for the target whatever addresses they name.
	WSDLDocs []APIDoc
	// JSONRPCServers are JSON-RPC endpoints (URLs, or paths on the target)
	// given with --jsonrpc; JSONRPCExcludeMethods glob patterns of methods
	// never called (--jsonrpc-exclude-methods).
	JSONRPCServers        []string
	JSONRPCExcludeMethods []string
	// GRPCServers are gRPC servers (URLs, or host:port) given with --grpc;
	// GRPCFiles their schema, from --grpc-proto (.proto files or descriptor
	// sets), for servers without reflection; GRPCExcludeMethods glob patterns
	// of methods never called (--grpc-exclude-methods).
	GRPCServers        []string
	GRPCFiles          []*descriptorpb.FileDescriptorProto
	GRPCExcludeMethods []string
	// MCPServers are MCP server URLs (or paths on the target) given with
	// --mcp, and MCPExcludeTools glob patterns of tool names never called
	// (--mcp-exclude-tools).
	MCPServers      []string
	MCPExcludeTools []string
	// GraphQLSchema is a schema given with --graphql-schema (introspection
	// JSON or SDL), for the endpoint at GraphQLURL.
	GraphQLSchema []byte
	GraphQLURL    string
	// FileWordlist and DirWordlist replace the embedded wordlists of the
	// discovery.wordlist checks. Nil means the embedded lists.
	FileWordlist, DirWordlist []string
	// DNS queries the resolvers used by the DNS checks. Nil means the
	// system's resolvers.
	DNS *dnsx.Client
	// ASN maps IP addresses to network owners. Nil means the embedded table,
	// loaded only when a check needs it.
	ASN *asn.DB
	// DebianWeakKeys lists RSA keys from Debian's broken OpenSSL
	// (--debian-weak-keys); nil skips that check.
	DebianWeakKeys *tlsx.WeakKeys
	// TrustStore holds the roots TLS checks validate against. Nil means
	// Mozilla's root store (embedded).
	TrustStore *truststore.Store
	// StartTLS is the protocol whose STARTTLS exchange precedes every TLS
	// connection to the target (yawast tls --starttls), or "".
	StartTLS string
	// Browser is the Chrome or Chromium executable for checks that drive a
	// headless browser. Empty means find one in the usual places.
	Browser string
	// Browsers is the scan's shared headless browser, started on first use.
	// Nil means each check that needs one starts its own (see Env.Browser).
	Browsers *browser.Pool
	// Render is when client-rendered pages are loaded in the browser for
	// discovery: "auto" (when a page needs it and a browser is available;
	// also ""), "always", or "never".
	Render string
	// Request is the request to the target to test (its method and body),
	// when it is not a plain GET: --method, --data, --content-type.
	Request *TargetRequest
	// Params restricts injection testing to parameters with these names
	// (--param): query, form, and JSON fields (by path, such as
	// "filter.limit"), cookies, and headers.
	Params []string
	// AllowHost, if set, says whether a check may connect to a host other
	// than the target that the target's records name (a mail domain's
	// client endpoints): the MCP server's --allow-target.
	AllowHost func(host string) bool
	// DKIMSelectors are DKIM selectors to check, besides common ones
	// (--dkim-selector).
	DKIMSelectors []string
	// Stack is whether checks skip probes the identified technology stack
	// rules out: "auto" (also "") or "off".
	Stack string
	// Assume declares technologies the scan cannot see (--assume), such as
	// "php", "linux", or "database:mysql".
	Assume []string
	// PHPPage is a PHP script to test for PHP-FPM CVE-2019-11043 (yawast-ng's
	// --php_page), in addition to those the crawl finds.
	PHPPage string
	// Auth is the accounts the scan signs in as (auth.login): the first
	// before the crawl, so the scan covers what it can reach; the second,
	// if any, for testing whether one account reaches another's pages
	// (auth.cross-account). nil for an unauthenticated scan.
	Auth *auth.Config
	// Inbox is the mailbox the scan reads the target's email in (the auth
	// section's inbox), or nil.
	Inbox *inbox.Inbox
	// Destructive lifts the safety filter (--destructive): requests that
	// look like they delete data, change the account's credentials, spend
	// money, send messages, or administer the server (inject.Hazard) are
	// crawled and tested like any other. Sign-out links are still avoided.
	Destructive bool
	// MailDomain is the email domain the mail transport checks examine
	// (yawast tls --mail-domain). Empty means the target's registrable
	// domain.
	MailDomain string
	// PreviousTicketKeys are the session ticket key names a baseline
	// report saw, by address, and PreviousAt when it finished.
	PreviousTicketKeys map[string]string
	PreviousAt         time.Time
	// TLSHosts are the TLS configurations of the application's hosts, by
	// address (host:port), the target's first, for tls.hosts to compare:
	// set for the final step of a scan with --tls-hosts all.
	TLSHosts map[string]HostTLS
	// TLSTarget is the target's address among TLSHosts.
	TLSTarget string
	// CTWatch looks up the host's certificates in Certificate Transparency
	// logs, through a third party (--ct-watch).
	CTWatch bool
	// IdleTimeout is how long auth.idle-timeout leaves a session unused
	// before checking whether it ended (--idle-timeout).
	IdleTimeout time.Duration
	// Compliance is the scheme the report is framed by (--compliance), for
	// checks whose findings only matter under it (FIPS-approved
	// algorithms, a system use notification: NIST SP 800-53's).
	Compliance string
}

// HostTLS is a host's TLS configuration, as tls.config observed it: the
// versions, each version's suites, and the groups (by tls.groups' value).
type HostTLS struct {
	Versions []string
	Suites   map[string][]string
	Groups   map[string][]string
}

// DefaultMaxPages is the default crawl budget. Active checks test every
// distinct parameter the crawl finds, so a larger crawl means more probes,
// not just more page requests.
const DefaultMaxPages = 1000

// Config configures a scan.
type Config struct {
	Settings Settings
	Target   *url.URL
	Checks   []Check // already selected
	Skipped  []Skip
	Level    Intrusiveness
	// Concurrency is how many checks run at once. A check waiting for an
	// email or a timer doesn't count, nor do those on accounts of their own
	// (Apart), which run beside the others; at 1, nothing runs beside
	// another.
	Concurrency int
	HTTP        *httpx.Client
	Catalog     *rules.Catalog
	Tool        finding.Tool
	Observer    Observer
	Log         *slog.Logger
	// Label names the scan's target in check results (CheckResult.Target),
	// when a report combines scans of several targets (yawast mail).
	Label string
	// Adjust, if set, may change a finding's severity (and add evidence data
	// saying why) after the rule's severity is applied: for context the
	// check cannot see, such as whether a mail domain's policy makes senders
	// validate its MX hosts' certificates.
	Adjust func(*finding.Finding)
	// DropRuleTags lists rule tags whose findings are not recorded: the
	// app profile drops deployment findings (HSTS, server banners) from
	// checks that also report on the application.
	DropRuleTags []string
	// Triage, if set, marks each finding (once its fingerprint is known) as
	// suppressed or as new or unchanged against a baseline.
	Triage func(*finding.Finding)
	// Explicit lists checks named exactly on the command line, which run
	// even when the identified stack rules them out.
	Explicit map[string]bool
	// TargetRedirect, if set, records how Target was resolved from the URL
	// given (ResolveTarget); the report includes it as an observation.
	TargetRedirect *TargetRedirect
}

// APIDoc is an API description given to the scan.
type APIDoc struct {
	Source string // the file path or URL
	Body   []byte
}

// Env is what a running check sees.
type Env struct {
	Target   *url.URL
	Settings Settings
	HTTP     *httpx.Client
	KB       *KB
	Log      *slog.Logger

	level    Intrusiveness
	meta     Meta
	emit     func(Meta, finding.Finding)
	useData  func(finding.DataSource)
	note     func(string)
	reported func(*url.URL) bool
	observe  func(Meta, finding.Observation)
	oobHit   func(Meta, finding.Finding)
	atEnd    func(string, func(context.Context) string)
	queue    *queue
}

// Browser returns the scan's shared headless browser and a function to call
// when done with it: when the scan has none (as in tests), a browser started
// for the caller and closed by that function.
func (e *Env) Browser() (*browser.Pool, func()) {
	if e.Settings.Browsers != nil {
		e.Settings.Browsers.UseCredentials(e.Target, e.HTTP.BrowserCredentials)
		return e.Settings.Browsers, func() {}
	}
	pool := browser.NewPool(BrowserConfig(e.HTTP, e.Settings.Browser))
	pool.UseCredentials(e.Target, e.HTTP.BrowserCredentials)
	return pool, pool.Close
}

// BrowserConfig is a browser configuration matching the HTTP client's: its
// proxy, User-Agent, and rate limit. Its credentials (--header, --cookie,
// and the session) are the pool's through UseCredentials, which Run sets.
func BrowserConfig(c *httpx.Client, exec string) browser.Config {
	cfg := browser.Config{Exec: exec}
	if c != nil {
		cfg.Proxy, cfg.UserAgent, cfg.Account = c.Proxy(), c.UserAgent(), c.Account
		if cert := c.ClientCert(); cert != nil {
			cfg.ClientCert, cfg.ClientCertFor = cert, func(h string) bool { return c.ClientCertFor(h) }
		}
	}
	return cfg
}

// Allows reports whether the scan permits actions at the given level. Checks
// use it to gate individual probes that are more intrusive than the check's
// declared baseline (for example, POST form injection).
func (e *Env) Allows(level Intrusiveness) bool { return level <= e.level }

// AllowsPoint reports whether payloads may be sent to p at this scan's level.
func (e *Env) AllowsPoint(p inject.Point) bool {
	if p.Idempotent() {
		return e.Allows(Safe)
	}
	return e.Allows(Intrusive)
}

// UseData records that the check relied on an external dataset, so the
// report identifies it.
func (e *Env) UseData(ds finding.DataSource) { e.useData(ds) }

// Observe records an observation: information about the target that is not
// a problem (see finding.ObservationKinds). Its kind must be declared in the
// check's Meta.Observes. Repeats (same kind, subject, and value) are dropped.
func (e *Env) Observe(o finding.Observation) { e.observe(e.meta, o) }

// Reported reports whether a finding has already been emitted, by any
// check, at u (compared by scheme, host, and path). Checks that summarize
// what others found (for example, final-phase checks) use it to avoid
// reporting the same content twice under a vaguer rule.
func (e *Env) Reported(u *url.URL) bool { return e.reported(u) }

// Note records a limit that reduced the check's coverage, such as a budget
// being reached. Notes appear in the report with the check's result; use
// them for what a user should act on (for example, a flag to raise), not
// for diagnostics, which belong in Log.
func (e *Env) Note(msg string) {
	e.Log.Info(msg)
	e.note(msg)
}

// Emit records a finding. Severity and title are taken from the rule catalog.
// Emitting a rule not declared in the check's Meta marks the check as failed.
func (e *Env) Emit(f finding.Finding) { e.emit(e.meta, f) }

// OOBHost returns a host for an out-of-band payload, and false when the
// scan has no out-of-band session (--oob): the check then leaves the
// payload out. hit makes the finding when the target reaches the host,
// with what it did (a DNS lookup, an HTTP request): it may be called after
// the check has returned, as late as the end of the scan, and from another
// goroutine; returning false reports nothing, and hit is called again, with
// all of them, when more arrives.
func (e *Env) OOBHost(hit func([]oob.Interaction) (finding.Finding, bool)) (string, bool) {
	if e.Settings.OOB == nil || e.oobHit == nil {
		return "", false
	}
	m, report := e.meta, e.oobHit
	return e.Settings.OOB.Payload(func(is []oob.Interaction) bool {
		f, ok := hit(is)
		if ok {
			report(m, f)
		}
		return ok
	}), true
}

// AtEnd has f called once the scan is over, after the wait for out-of-band
// interactions, also when it was interrupted: to put back what had to stay
// until then. What f returns, unless empty, is added to the check's notes.
func (e *Env) AtEnd(f func(context.Context) string) {
	if e.atEnd != nil {
		e.atEnd(e.meta.ID, f)
	}
}

// Run executes the configured checks phase by phase and returns the report.
// Check failures are recorded in the report; Run only returns an error for
// problems that prevent the scan as a whole (e.g. cancellation).
func Run(ctx context.Context, cfg Config) (*finding.Report, error) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Settings.Versions == nil {
		db, err := versions.Embedded()
		if err != nil {
			return nil, err
		}
		cfg.Settings.Versions = db
	}
	if cfg.Settings.Retire == nil {
		repo, err := retire.Embedded()
		if err != nil {
			return nil, err
		}
		cfg.Settings.Retire = repo
	}
	if cfg.Settings.DNS == nil {
		cfg.Settings.DNS = dnsx.New(nil)
	}
	if cfg.Settings.MaxPages <= 0 {
		cfg.Settings.MaxPages = DefaultMaxPages
	}
	if cfg.Settings.TimeDelay <= 0 {
		cfg.Settings.TimeDelay = 3 * time.Second
	}
	if cfg.Target == nil {
		return nil, errors.New("engine: no target")
	}
	if cfg.Target.Path == "" {
		t := *cfg.Target
		t.Path = "/"
		cfg.Target = &t
	}
	r := &runner{cfg: cfg, kb: NewKB(), seen: map[string]bool{}, usedRules: map[string]bool{}, locations: map[string]bool{}, observed: map[string]bool{},
		active: map[string]time.Time{}}
	stopProgress := r.progress(ctx)
	defer stopProgress()
	stopThrottle := r.throttleWatch(ctx)
	defer stopThrottle()
	return r.run(ctx)
}

type runner struct {
	cfg Config
	kb  *KB

	mu           sync.Mutex
	findings     []finding.Finding
	results      []finding.CheckResult
	seen         map[string]bool
	usedRules    map[string]bool
	locations    map[string]bool // locationKey of every finding
	observations []finding.Observation
	observed     map[string]bool
	fatal        error                // first failure of a Required check
	active       map[string]time.Time // checks running, since when
	data         []finding.DataSource
	atEnd        []endTask
	late         map[string]int // findings added after their check ended (out of band), by check
	oobStats     *oob.Stats
	idle         idleTime
}

func locationKey(u *url.URL) string {
	return strings.ToLower(u.Scheme+"://"+u.Host) + u.Path
}

func (r *runner) reportedAt(u *url.URL) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.locations[locationKey(u)]
}

func (r *runner) notify(ev finding.Event) {
	if r.cfg.Observer != nil {
		r.cfg.Observer.OnEvent(ev)
	}
}

func (r *runner) run(ctx context.Context) (*finding.Report, error) {
	rep := &finding.Report{
		SchemaVersion: finding.SchemaVersion,
		Tool:          r.cfg.Tool,
		Target:        r.cfg.Target.String(),
		Level:         r.cfg.Level.String(),
		StartedAt:     time.Now().UTC(),
	}
	r.notify(finding.Event{Type: finding.EventScanStart, Time: rep.StartedAt, Target: rep.Target})

	for _, s := range r.cfg.Skipped {
		r.results = append(r.results, finding.CheckResult{ID: s.Meta.ID, Target: r.cfg.Label, Status: finding.CheckSkipped, Reason: s.Reason})
	}
	if tr := r.cfg.TargetRedirect; tr != nil {
		o := finding.Observation{Kind: "target.redirect", CheckID: "engine", Subject: tr.From, Value: r.cfg.Target.String(),
			Items: tr.Hops, Data: map[string]string{}}
		if tr.Fallback {
			o.Data["https_fallback"] = "true"
		}
		if tr.Offsite != "" {
			o.Data["offsite_not_followed"] = tr.Offsite
		}
		r.observed[o.ObservationKey()] = true
		r.observations = append(r.observations, o)
	}

	if s := r.cfg.Settings.OOB; s != nil {
		s.Start(ctx)
	}
	checks := slices.Clone(r.cfg.Checks)
	sortChecks(checks)
	q := newQueue(r, checks)
	// stop ends the checks running beside the phases, and waits for them.
	apartCtx, cancelApart := context.WithCancel(ctx)
	defer cancelApart()
	stop := func() { cancelApart(); q.join(false) }
	for phase := PhaseRecon; phase <= PhaseFinal; phase++ {
		switch phase {
		case PhaseStore:
			// Everything the checks apart read has been collected.
			q.startApart(apartCtx)
		case PhaseLoad:
			// Its probes are timed, on a server doing nothing else.
			if q.has(phase) {
				q.join(true)
			}
		case PhaseFinal:
			q.last()
		}
		q.runPhase(ctx, phase)
		if err := ctx.Err(); err != nil {
			rep.Incomplete = "scan interrupted: " + err.Error()
			stop()
			r.finishOOB(ctx, -1)
			r.runAtEnd(ctx)
			return r.finish(rep), err
		}
		r.mu.Lock()
		fatal := r.fatal
		r.mu.Unlock()
		if fatal != nil {
			rep.Incomplete = fatal.Error()
			stop()
			r.finishOOB(ctx, -1)
			r.runAtEnd(ctx)
			return r.finish(rep), fatal
		}
	}
	q.join(false)
	r.finishOOB(ctx, r.cfg.Settings.OOBWait)
	r.runAtEnd(ctx)
	return r.finish(rep), nil
}

// endTask is what a check left to do after the scan (Env.AtEnd).
type endTask struct {
	check string
	do    func(context.Context) string
}

// maxAtEnd bounds the end tasks together, on an interrupted scan too.
const maxAtEnd = 2 * time.Minute

// runAtEnd runs the end tasks, the last left first.
func (r *runner) runAtEnd(ctx context.Context) {
	r.mu.Lock()
	tasks := r.atEnd
	r.atEnd = nil
	r.mu.Unlock()
	if len(tasks) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), maxAtEnd)
	defer cancel()
	for _, t := range slices.Backward(tasks) {
		note := t.do(httpx.WithCheck(ctx, t.check))
		if note == "" {
			continue
		}
		r.mu.Lock()
		for i := range r.results {
			if r.results[i].ID == t.check {
				r.results[i].Notes = append(r.results[i].Notes, note)
			}
		}
		r.mu.Unlock()
	}
}

// finishOOB waits for out-of-band interactions that come late (10s when
// wait is zero; none when negative, as on an interrupted scan), and ends
// the session.
func (r *runner) finishOOB(ctx context.Context, wait time.Duration) {
	s := r.cfg.Settings.OOB
	if s == nil {
		return
	}
	switch {
	case wait < 0 || ctx.Err() != nil:
		wait = 0
	case wait == 0:
		wait = 10 * time.Second
	}
	r.cfg.Log.Debug("waiting for out-of-band interactions", "server", s.Server(), "for", wait)
	started := time.Now()
	st := s.Finish(ctx, wait)
	r.idle.add("out-of-band interactions", time.Since(started))
	r.mu.Lock()
	r.oobStats = &st
	r.mu.Unlock()
}

func (r *runner) runCheck(ctx context.Context, c Check, q *queue) {
	m := c.Meta()
	ctx = idle.Track(ctx, &checkSlot{q: q, id: m.ID})
	log := r.cfg.Log.With("check", m.ID)
	r.notify(finding.Event{Type: finding.EventCheckStart, Time: time.Now().UTC(), Check: &finding.CheckResult{ID: m.ID, Target: r.cfg.Label}})

	var (
		count   int
		emitErr error
		notes   []string
		countMu sync.Mutex
	)
	observe := func(m Meta, o finding.Observation) {
		if err := r.addObservation(m, o); err != nil {
			countMu.Lock()
			if emitErr == nil {
				emitErr = err
			}
			countMu.Unlock()
		}
	}
	env := &Env{
		queue:    q,
		Target:   r.cfg.Target,
		Settings: r.cfg.Settings,
		HTTP:     r.cfg.HTTP,
		KB:       r.kb,
		Log:      log,
		level:    r.cfg.Level,
		meta:     m,
		useData: func(ds finding.DataSource) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if !slices.Contains(r.data, ds) {
				r.data = append(r.data, ds)
			}
		},
		reported: r.reportedAt,
		observe:  observe,
		oobHit:   r.addLateFinding,
		atEnd: func(check string, f func(context.Context) string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.atEnd = append(r.atEnd, endTask{check, f})
		},
		note: func(msg string) {
			countMu.Lock()
			defer countMu.Unlock()
			notes = append(notes, msg)
		},
		emit: func(m Meta, f finding.Finding) {
			added, err := r.addFinding(m, f)
			countMu.Lock()
			defer countMu.Unlock()
			if added {
				count++
			}
			if err != nil && emitErr == nil {
				emitErr = err
			}
		},
	}

	if reason := r.notApplicable(env, m); reason != "" {
		res := finding.CheckResult{ID: m.ID, Target: r.cfg.Label, Status: finding.CheckSkipped, Reason: "not applicable: " + reason}
		r.mu.Lock()
		r.results = append(r.results, res)
		r.mu.Unlock()
		log.Debug("check not applicable", "reason", reason)
		r.notify(finding.Event{Type: finding.EventCheckDone, Time: time.Now().UTC(), Check: &res})
		return
	}

	start := time.Now()
	r.running(m.ID, true)
	err := func() error {
		if m.Writes && env.Allows(Intrusive) {
			defer env.BeginWrites(ctx)()
		}
		return safeRun(httpx.WithCheck(ctx, m.ID), c, env)
	}()
	r.running(m.ID, false)
	res := finding.CheckResult{ID: m.ID, Target: r.cfg.Label, Status: finding.CheckOK, DurationMS: time.Since(start).Milliseconds()}
	countMu.Lock()
	err = errors.Join(err, emitErr)
	res.Findings = count
	res.Notes = notes
	countMu.Unlock()
	if err != nil {
		res.Status = finding.CheckError
		res.Reason = err.Error()
		log.Warn("check failed", "err", err)
	}

	r.mu.Lock()
	r.results = append(r.results, res)
	if err != nil && m.Required && r.fatal == nil {
		r.fatal = fmt.Errorf("required check %s failed: %w", m.ID, err)
	}
	r.mu.Unlock()
	r.notify(finding.Event{Type: finding.EventCheckDone, Time: time.Now().UTC(), Check: &res})
}

func safeRun(ctx context.Context, c Check, env *Env) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf(finding.PanicPrefix+"%v\n%s", p, debug.Stack())
		}
	}()
	return c.Run(ctx, env)
}

var errUnknownRule = errors.New("unknown rule")

func (r *runner) addFinding(m Meta, f finding.Finding) (bool, error) {
	if !slices.Contains(m.Rules, f.RuleID) {
		return false, fmt.Errorf("check %s emitted undeclared rule %q", m.ID, f.RuleID)
	}
	rule, ok := r.cfg.Catalog.Get(f.RuleID)
	if !ok {
		return false, fmt.Errorf("%w %q", errUnknownRule, f.RuleID)
	}
	for _, t := range rule.Tags {
		if slices.Contains(r.cfg.DropRuleTags, t) {
			return false, nil
		}
	}
	f.CheckID = m.ID
	f.Severity = rule.Severity
	if r.cfg.Adjust != nil {
		r.cfg.Adjust(&f)
	}
	if f.Title == "" {
		f.Title = rule.Name
	}
	if f.Timestamp.IsZero() {
		f.Timestamp = time.Now().UTC()
	}
	f.Fingerprint = f.ComputeFingerprint()
	if r.cfg.Triage != nil {
		r.cfg.Triage(&f)
	}

	r.mu.Lock()
	if r.seen[f.Fingerprint] {
		// The same finding again: kept once, as its most confident report
		// (an in-band SSRF's firm, then its out-of-band lookup's certain).
		for i := range r.findings {
			if r.findings[i].Fingerprint == f.Fingerprint && f.Confidence > r.findings[i].Confidence {
				r.findings[i] = f
				break
			}
		}
		r.mu.Unlock()
		return false, nil
	}
	r.seen[f.Fingerprint] = true
	r.usedRules[f.RuleID] = true
	if u, err := url.Parse(f.Location.URL); err == nil {
		r.locations[locationKey(u)] = true
	}
	r.findings = append(r.findings, f)
	r.mu.Unlock()

	r.notify(finding.Event{Type: finding.EventFinding, Time: f.Timestamp, Finding: &f})
	return true, nil
}

// addLateFinding adds a finding an out-of-band interaction made, counted
// for its check, which may have ended already.
func (r *runner) addLateFinding(m Meta, f finding.Finding) {
	added, err := r.addFinding(m, f)
	if err != nil {
		r.cfg.Log.Warn("out-of-band finding refused", "check", m.ID, "err", err)
		return
	}
	if added {
		r.mu.Lock()
		if r.late == nil {
			r.late = map[string]int{}
		}
		r.late[m.ID]++
		r.mu.Unlock()
	}
}

func (r *runner) addObservation(m Meta, o finding.Observation) error {
	if _, known := finding.ObservationKinds[o.Kind]; !known {
		return fmt.Errorf("check %s recorded unknown observation kind %q", m.ID, o.Kind)
	}
	if !slices.Contains(m.Observes, o.Kind) {
		return fmt.Errorf("check %s recorded undeclared observation kind %q", m.ID, o.Kind)
	}
	o.CheckID = m.ID
	r.mu.Lock()
	k := o.ObservationKey()
	if r.observed[k] {
		r.mu.Unlock()
		return nil
	}
	r.observed[k] = true
	r.observations = append(r.observations, o)
	r.mu.Unlock()
	r.notify(finding.Event{Type: finding.EventObservation, Time: time.Now().UTC(), Observation: &o})
	return nil
}

func (r *runner) finish(rep *finding.Report) *finding.Report {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Deterministic ordering: severity desc, then rule, then location.
	sort.SliceStable(r.findings, func(i, j int) bool {
		a, b := r.findings[i], r.findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Fingerprint < b.Fingerprint
	})
	sort.Slice(r.results, func(i, j int) bool { return r.results[i].ID < r.results[j].ID })
	for i := range r.results {
		r.results[i].Findings += r.late[r.results[i].ID]
	}

	rep.Findings = append([]finding.Finding{}, r.findings...)
	rep.Checks = append([]finding.CheckResult{}, r.results...)
	if r.cfg.HTTP != nil {
		sessionNotes(rep, r.cfg.HTTP)
		unrestoredNotes(rep, r.cfg.HTTP)
		heldRecordNotes(rep, r.cfg.HTTP)
		heldHarmfulNotes(rep, r.cfg.HTTP)
		targetNotes(rep, r.cfg.HTTP)
		consumedNotes(rep, r.cfg.HTTP)
	}
	// Deterministic ordering: kind, subject, value.
	rep.Observations = append([]finding.Observation{}, r.observations...)
	sort.Slice(rep.Observations, func(i, j int) bool {
		a, b := rep.Observations[i], rep.Observations[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Value < b.Value
	})
	rep.FinishedAt = time.Now().UTC()
	rep.Stats = finding.Stats{BySev: map[string]int{}}
	rep.Stats.IdleFor, rep.Stats.Idle = r.idle.seconds()
	if r.cfg.HTTP != nil {
		rep.Stats.Requests = r.cfg.HTTP.RequestCount()
		rep.Stats.OutOfScope = r.cfg.HTTP.OutOfScopeCount()
		rep.Stats.Held = r.cfg.HTTP.HarmfulCount()
		budgetStats(rep, r.cfg.HTTP)
		rep.Stats.Failed = r.cfg.HTTP.FailedCount()
		if t, ok := r.cfg.HTTP.Throttled(); ok {
			rep.Stats.Throttled = t.Refused
			rep.Stats.ThrottledRate = math.Round(t.Slowest*100) / 100
			for _, rt := range t.Routes[:min(len(t.Routes), maxThrottledRoutes)] {
				rep.Stats.ThrottledRoutes = append(rep.Stats.ThrottledRoutes, fmt.Sprintf("%s (%d)", rt.Route, rt.Refused))
			}
		}
	}
	if st := r.oobStats; st != nil {
		rep.Stats.OOB = &finding.OOBStats{Server: st.Server, Payloads: st.Payloads, Interactions: st.Interactions, Matched: st.Matched}
		if st.PollError != nil {
			rep.Stats.OOB.Error = st.PollError.Error()
		}
	}
	for _, f := range rep.Findings {
		rep.Stats.BySev[f.Severity.String()]++
		if f.Suppression != nil {
			rep.Stats.Suppressed++
		}
		if f.BaselineState == finding.BaselineUnchanged {
			rep.Stats.Unchanged++
		}
	}
	rep.DataSources = append([]finding.DataSource(nil), r.data...)
	sort.Slice(rep.DataSources, func(i, j int) bool { return rep.DataSources[i].Name < rep.DataSources[j].Name })
	rep.Rules = []finding.Rule{}
	for id := range r.usedRules {
		if rule, ok := r.cfg.Catalog.Get(id); ok {
			rep.Rules = append(rep.Rules, rule)
		}
	}
	sort.Slice(rep.Rules, func(i, j int) bool { return rep.Rules[i].ID < rep.Rules[j].ID })

	stats := rep.Stats
	r.notify(finding.Event{Type: finding.EventScanDone, Time: rep.FinishedAt, Stats: &stats})
	return rep
}

// notApplicable returns why the check's requirements are ruled out by the
// identified stack, or its affected versions by the known ones, or "".
// Checks named exactly are always run.
func (r *runner) notApplicable(env *Env, m Meta) string {
	if r.cfg.Explicit[m.ID] {
		return ""
	}
	if applicability != nil {
		for _, req := range m.Requires {
			if ex, why := applicability(env, req); ex {
				return "needs " + req.Dimension + " " + strings.Join(req.Names, " or ") + ", and " + why +
					" (--stack off runs it)"
			}
		}
	}
	if versionApplicability != nil && len(m.Affects) > 0 {
		if ex, why := versionApplicability(env, m.Affects); ex {
			return why + " (--stack off runs it)"
		}
	}
	return ""
}

// sessionNotes reports what happened to a signed-in session: on the
// auth.login result, how often it was lost and restored; and, when it could
// not be restored, the report is incomplete, since later requests were not
// signed in.
func targetNotes(rep *finding.Report, c *httpx.Client) {
	if t, ok := c.Throttled(); ok && t.GaveUp > 0 && rep.Incomplete == "" {
		rep.Incomplete = fmt.Sprintf("the target limits how many requests it answers: from %s it refused %d as too many, and %d got no other "+
			"answer after the scan slowed down (to %.2f requests a second) and asked again; --rate below that, or allowing the scanner "+
			"past the limit, tests them all", t.Since.UTC().Format(time.RFC3339), t.Refused, t.GaveUp, t.Slowest)
	}
	if slow := c.SlowRoutes(); len(slow) > 0 && rep.Incomplete == "" {
		var names []string
		for _, k := range slices.Sorted(maps.Keys(slow)) {
			names = append(names, fmt.Sprintf("%s (%d requests)", k, slow[k]))
		}
		rep.Incomplete = "some addresses took so long to answer, time after time, that the rest of their tests weren't sent: " +
			strings.Join(names[:min(len(names), 8)], ", ")
	}
	h, ok := c.TargetHealth()
	if !ok {
		return
	}
	msg := fmt.Sprintf("the target stopped responding at %s (the last request without an answer: %s); %d requests weren't sent while it was down",
		h.Since.UTC().Format(time.RFC3339), h.LastURL, h.Held)
	if h.Restored > 0 {
		msg += fmt.Sprintf("; it answered again %d times", h.Restored)
	}
	if h.Down {
		msg += ", and not at the end of the scan"
	}
	if rep.Incomplete == "" {
		rep.Incomplete = msg
	}
}

// budgetStats records the endpoints whose creation budget was spent, and
// counts the requests held for it.
func budgetStats(rep *finding.Report, c *httpx.Client) {
	endpoints, held := c.CreationBudget()
	rep.Stats.CreationBudgetSpent = endpoints
	rep.Stats.Held += int64(held)
}

func sessionNotes(rep *finding.Report, c *httpx.Client) {
	if n, why := c.Lanes(); n > 0 || why != "" {
		note := fmt.Sprintf("%d more sessions of the account were opened, for tests that only read to go on side by side", n)
		if why != "" {
			note = "tests that only read weren't sent side by side in sessions of their own: " + why
		}
		if i := slices.IndexFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "auth.login" }); i >= 0 {
			rep.Checks[i].Notes = append(rep.Checks[i].Notes, note)
		}
	}
	st, ok := c.SessionStats()
	if !ok || (st.Lost == 0 && st.Renewed == 0 && st.Broken == 0) {
		return
	}
	i := slices.IndexFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "auth.login" })
	if st.Renewed > 0 && i >= 0 {
		rep.Checks[i].Notes = append(rep.Checks[i].Notes, fmt.Sprintf("the session's token was renewed %d times before it expired", st.Renewed))
	}
	if i >= 0 {
		if st.Broken > 0 {
			rep.Checks[i].Notes = append(rep.Checks[i].Notes, fmt.Sprintf("a request broke the session %d times (every page failed in it), and the scan "+
				"signed in again", st.Broken))
		}
		if len(st.BrokenBy) > 0 {
			rep.Checks[i].Notes = append(rep.Checks[i].Notes, "values the site doesn't use of these parameters broke or ended the session, and were then tested "+
				"signed out: "+strings.Join(st.BrokenBy, ", "))
		}
	}
	if st.Lost == 0 {
		return
	}
	note := fmt.Sprintf("the session was lost %d times during the scan and signed in again %d times", st.Lost, st.Restored)
	if st.Failed {
		note += fmt.Sprintf("; then it could not be restored (%s) at %s, and later requests were not signed in", st.Err, st.FailedAt)
		if rep.Incomplete == "" {
			rep.Incomplete = "the signed-in session was lost and could not be restored (" + st.Err + "); results after " +
				st.FailedAt + " are from a signed-out scan"
		}
	}
	if i >= 0 {
		rep.Checks[i].Notes = append(rep.Checks[i].Notes, note)
	}
}

// unrestoredNotes says, with the checks that left them, which records the
// scan edited and couldn't put back.
func unrestoredNotes(rep *finding.Report, c *httpx.Client) {
	by := c.Unrestored()
	for i := range rep.Checks {
		if forms := by[rep.Checks[i].ID]; len(forms) > 0 {
			rep.Checks[i].Notes = append(rep.Checks[i].Notes, "couldn't put back the record edited through: "+strings.Join(forms, ", ")+
				"; it holds a test's value, and tests of the form after that may not have reached it")
		}
	}
}

// heldRecordNotes says, with each check, which forms and endpoints it
// didn't fully test because they had made --max-records records.
func heldRecordNotes(rep *finding.Report, c *httpx.Client) {
	by := c.HeldRecords()
	for i := range rep.Checks {
		if forms := by[rep.Checks[i].ID]; len(forms) > 0 {
			rep.Checks[i].Notes = append(rep.Checks[i].Notes, "not fully tested, because they had made as many records as --max-records allows (requests not sent): "+
				strings.Join(forms, ", "))
		}
	}
}

// maxHeldEndpoints bounds the endpoints a check's note names.
const maxHeldEndpoints = 10

// heldHarmfulNotes says, with each check, which endpoints its tests weren't
// sent to because they looked destructive (an administration area's), which
// the check itself didn't know.
func heldHarmfulNotes(rep *finding.Report, c *httpx.Client) {
	by := c.HeldHarmful()
	for i := range rep.Checks {
		held := by[rep.Checks[i].ID]
		if len(held) == 0 {
			continue
		}
		more := ""
		if n := len(held) - maxHeldEndpoints; n > 0 {
			held, more = held[:maxHeldEndpoints], fmt.Sprintf(", and %d more", n)
		}
		rep.Checks[i].Notes = append(rep.Checks[i].Notes, "requests that look like they change the site's setup weren't sent: "+strings.Join(held, ", ")+more+
			"; to test them too, on a disposable system, use --destructive")
	}
}

// running records a check starting or ending, for the progress log.
func (r *runner) running(id string, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if on {
		r.active[id] = time.Now()
	} else {
		delete(r.active, id)
	}
}

// maxThrottledRoutes bounds the routes a report lists as refusing.
const maxThrottledRoutes = 10

// throttleEvery is how often the target's limit on requests is looked at.
var throttleEvery = 15 * time.Second

// throttleWatch logs, at the usual level, when the target starts refusing
// requests as too many: the rate the scan is held to, when it changes by a
// quarter or more, and each route paused on its own (BookStack's exports),
// once. A scan slowed to a crawl by a limit says so while it runs, not
// only in its report. It returns a function that stops it.
func (r *runner) throttleWatch(ctx context.Context) func() {
	if r.cfg.HTTP == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(throttleEvery)
		defer t.Stop()
		var lastRate float64
		told := map[string]bool{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			rate, paused := r.cfg.HTTP.ThrottleNow()
			if rate > 0 && (lastRate == 0 || rate < lastRate*0.75 || rate > lastRate*1.25) {
				r.cfg.Log.Info(fmt.Sprintf("the target refuses requests as too many: the scan is held to %.2f requests a second", rate))
				lastRate = rate
			}
			for _, route := range paused {
				if !told[route] {
					told[route] = true
					r.cfg.Log.Info("the target refuses requests to " + route + " as too many: they're put off until it answers them again")
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// progressEvery is how often the progress log is written.
var progressEvery = time.Minute

// progress logs, every progressEvery at debug level, the checks running
// (and for how long), each one's requests in that time, and the scan's
// requests, failures, and requests held: a scan that has stalled, or a
// check that is slow, shows. It returns a function that stops it.
func (r *runner) progress(ctx context.Context) func() {
	if r.cfg.HTTP == nil || !r.cfg.Log.Enabled(ctx, slog.LevelDebug) {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(progressEvery)
		defer t.Stop()
		last := map[string]int64{}
		lastTotal := r.cfg.HTTP.RequestCount()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			r.mu.Lock()
			var running []string
			for id, since := range r.active {
				running = append(running, fmt.Sprintf("%s (%s)", id, time.Since(since).Round(time.Second)))
			}
			r.mu.Unlock()
			sort.Strings(running)
			counts := r.cfg.HTTP.CheckRequests()
			var rates []string
			for id, n := range counts {
				if d := n - last[id]; d > 0 {
					rates = append(rates, fmt.Sprintf("%s %d", id, d))
				}
			}
			sort.Strings(rates)
			last = counts
			total := r.cfg.HTTP.RequestCount()
			r.cfg.Log.Debug("progress", "running", strings.Join(running, ", "), "requests_last_interval", total-lastTotal,
				"by_check", strings.Join(rates, ", "), "requests", total, "failed", r.cfg.HTTP.FailedCount(),
				"held", r.cfg.HTTP.HarmfulCount())
			lastTotal = total
		}
	}()
	// Stopped, it has written its last line.
	return func() {
		cancel()
		<-done
	}
}

// consumedNotes notes, with the crawl's result, the pages that said each
// view uses them up: viewed once, not tested.
func consumedNotes(rep *finding.Report, c *httpx.Client) {
	pages := c.ConsumedPages()
	if len(pages) == 0 {
		return
	}
	i := slices.IndexFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "discovery.crawl" })
	if i < 0 {
		return
	}
	shown := pages[:min(len(pages), 10)]
	note := fmt.Sprintf("%d pages said each view uses them up (a one-time secret, a link that expires after so many views), "+
		"so they were viewed once and not again, nor tested (--destructive tests them): %s", len(pages), strings.Join(shown, ", "))
	if len(pages) > len(shown) {
		note += fmt.Sprintf(", and %d more", len(pages)-len(shown))
	}
	rep.Checks[i].Notes = append(rep.Checks[i].Notes, note)
}
