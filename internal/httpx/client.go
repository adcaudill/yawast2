// Package httpx provides the single instrumented HTTP client used by a scan.
// Every request goes through it so that rate limiting, proxying, auth headers,
// and evidence capture are applied consistently.
package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adcaudill/yawast2/internal/version"

	"golang.org/x/time/rate"
)

// Options configures a Client.
type Options struct {
	UserAgent string
	// Secrets are credentials to redact from evidence besides those in
	// Cookie and Headers (the accounts' passwords and tokens), whether or
	// not they are ever sent.
	Secrets []string
	Proxy   string        // e.g. http://127.0.0.1:8080 for Burp
	Timeout time.Duration // per-request timeout
	// RequestsPerSecond limits request rate; 0 means unlimited.
	RequestsPerSecond float64
	// Headers are added to every request (e.g. Authorization).
	Headers http.Header
	// Cookies are added to every request, as a raw Cookie header value.
	Cookie string
	// MaxBodyBytes bounds how much of each response body is read.
	MaxBodyBytes int64
	// InsecureSkipVerify disables certificate validation (TLS issues are
	// reported by TLS checks, not by refusing to scan).
	InsecureSkipVerify bool
	// ClientCert is a TLS client certificate (mutual TLS), presented to the
	// hosts ClientCertFor accepts (all, when nil).
	ClientCert    *tls.Certificate
	ClientCertFor func(host string) bool
	// FollowRedirects controls automatic redirect handling.
	FollowRedirects bool
	// Scope, if set, limits the URLs on the target's site that may be
	// requested; others fail with ErrOutOfScope and are never sent.
	Scope *Scope
	// SignsOut, if set, says a request would end the session (a sign-out
	// link): one that would carry the scan's session fails with
	// ErrSignsOut and is never sent. A check that crawls, guesses paths,
	// or replays the site's links can't end the signed-in scan by
	// mistake; requests with a session of their own (WithSession,
	// Anonymous) are sent.
	SignsOut func(method string, u *url.URL) bool
	// Harmful, if set, says a request would change the site by its method
	// and URL alone (a link that deletes, deactivates, installs): it fails
	// with ErrHarmful and is never sent, whichever check sends it. Checks
	// hold such requests themselves (the safety filter); this is the
	// backstop for a link one of them follows without asking.
	Harmful func(method string, u *url.URL) bool
	// HealthURL, if set, is requested to tell whether the target still
	// answers after a run of requests with no response (see health).
	HealthURL string
	// Trace, if set, gets a JSON line for every request (TraceEntry):
	// --trace.
	Trace io.Writer
	// CreationBudget, if positive, is how many records one endpoint may
	// make before its requests other than GET aren't sent (see
	// creations).
	CreationBudget int
	// SpareViewLimited holds GETs of a page, after the first, that said
	// each view uses it up (a one-time secret, a link that expires after
	// so many views): see consumed.
	SpareViewLimited bool
}

// DefaultOptions returns sensible defaults.
func DefaultOptions() Options {
	return Options{
		UserAgent:          version.UserAgent(),
		Timeout:            15 * time.Second,
		MaxBodyBytes:       2 << 20,
		InsecureSkipVerify: true,
	}
}

// maxServerErrors bounds how many 5xx responses a client retains.
const maxServerErrors = 200

// maxClientErrors bounds how many 4xx responses a client retains.
const maxClientErrors = 100

// maxRedirects bounds how many redirects with a body a client retains, and
// minRedirectBody is the smallest body kept: a redirect's own text
// ("Redirecting to /login", "Object moved") is shorter.
const (
	maxRedirects    = 100
	minRedirectBody = 1024
)

// Client is safe for concurrent use.
type Client struct {
	hc     *http.Client
	slowHC *http.Client // hc, with a longer timeout (Slow)
	h2cHC  *http.Client // hc, speaking HTTP/2 in the clear (HTTP2)
	// certHC and certSlowHC present the client certificate (ClientCert), to
	// the hosts it goes to; baseTr is the transport all are made from.
	certHC, certSlowHC *http.Client
	baseTr             *http.Transport
	h2Hosts            sync.Map // hosts that speak only HTTP/2 (PreferHTTP2)
	opts               Options
	proxy              *url.URL // nil for direct connections
	limiter            *rate.Limiter
	// throttle slows the client to what the target accepts.
	throttle throttle
	// consumed holds pages each view uses up.
	consumed consumed
	count    atomic.Int64
	// outOfScope counts requests the scope refused.
	outOfScope atomic.Int64
	// harmfulCount counts requests Options.Harmful (or AddHarmful's rules)
	// held.
	harmfulCount atomic.Int64
	// harmful are rules added once the scan knows more (AddHarmful).
	harmful   atomic.Pointer[[]func(method string, u *url.URL) bool]
	harmfulBy map[string]map[string]bool // writes held, by check (noteHarmful)
	harmfulMu sync.Mutex
	// failed counts requests that got no response, after retries.
	failed atomic.Int64
	// health watches whether the target answers at all.
	health health
	slow   slowness
	// tr traces requests and counts each check's.
	tr tracer
	// budget limits the records an endpoint makes.
	budget *creations
	// unrestored are edited records that couldn't be put back.
	unrestored unrestored
	// resolved caches host names' addresses for direct connections.
	resolved sync.Map

	errMu        sync.Mutex
	serverErrors []*Exchange
	clientErrors []*Exchange
	errorKinds   map[string]bool
	redirects    []*Exchange
	redirectSeen map[string]bool
	refused      []refusal
	refusedSeen  map[string]bool
	cookieSeen   map[string]bool
	cookieSets   []*Exchange

	session atomic.Pointer[Session]

	// guard watches a signed-in session (SetSessionGuard).
	guardMu sync.Mutex
	guard   *guardState
	beside  sync.RWMutex // held for writing while a test times the target (Quiet)
	lanes   lanes        // more sessions of the account (lanes.go)
	// secrets are the credentials given in options (--cookie values and
	// sensitive --header values), redacted from evidence like the session's.
	secretsMu sync.RWMutex
	secrets   []string
}

// sensitiveHeader recognizes request headers whose values are credentials.
var sensitiveHeader = regexp.MustCompile(`(?i)authorization|auth|token|key|secret|session|cookie|password|passwd|signature|credential`)

// minOptionSecret is the shortest value from options treated as a secret:
// shorter cookie values (theme=dark) are rarely credentials, and replacing
// them everywhere would garble evidence.
const minOptionSecret = 8

// optionSecrets returns the credentials in opts: every value of Cookie, and
// the values of sensitive headers (with any scheme, such as "Bearer",
// removed too, so the token alone is also caught).
func optionSecrets(opts Options) []string {
	var out []string
	add := func(v string) {
		if v = strings.TrimSpace(v); len(v) >= minOptionSecret {
			out = append(out, v)
		}
	}
	for _, part := range strings.Split(opts.Cookie, ";") {
		if _, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			add(v)
		}
	}
	for _, v := range opts.Secrets {
		add(v)
	}
	for name, vs := range opts.Headers {
		if !sensitiveHeader.MatchString(name) {
			continue
		}
		for _, v := range vs {
			add(v)
			if strings.EqualFold(name, "Cookie") {
				for _, part := range strings.Split(v, ";") {
					if _, cv, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
						add(cv)
					}
				}
			}
			if _, token, ok := strings.Cut(strings.TrimSpace(v), " "); ok {
				add(token)
			}
		}
	}
	return out
}

// Session is an authenticated session, sent with every request: cookies
// (merged with any the request has) and headers (such as a bearer token).
// Secrets are redacted from evidence.
type Session struct {
	Cookie  string
	Headers http.Header
	Secrets []string
	// SendsTo, if set, says which hosts the session's cookies and headers
	// may be sent to (the target's, and those its account names): a
	// request to another host (a script on a CDN, a redirect off the
	// site) goes without them. Its secrets are redacted either way.
	SendsTo func(host string) bool
	// RenewAt, if set, is when the session guard gets a new session
	// (Restore), before the next request: a token that expires (an OAuth2
	// access token), renewed before it does.
	RenewAt time.Time
	// Challenge, if set, answers the server's 401 with credentials for a
	// challenge and response scheme (Digest, NTLM), on the hosts SendsTo
	// allows.
	Challenge *Challenge
	// BrowserHeld says the headless browser holds the session's cookies
	// already (it signed in): BrowserCredentials doesn't hand them over
	// again.
	BrowserHeld bool
}

// BrowserCredentials is what the headless browser sends to a URL besides
// its own cookies: the same credentials as this client's requests, for the
// same hosts.
type BrowserCredentials struct {
	Headers http.Header // added where a request has none of the name
	// Cookie is a Cookie header value whose cookies the browser should
	// hold for the URL's host.
	Cookie string
	// User and Password answer an HTTP authentication prompt (Basic,
	// Digest, NTLM).
	User, Password string
}

// Empty reports whether there is nothing to send.
func (b BrowserCredentials) Empty() bool {
	return len(b.Headers) == 0 && b.Cookie == "" && b.User == ""
}

// site returns the target's host name: the scope's, or the health URL's
// (the target page); "" when the client has neither.
func (c *Client) site() string {
	if d := c.opts.Scope.domain(); d != "" {
		return d
	}
	if u, err := url.Parse(c.opts.HealthURL); err == nil && c.opts.HealthURL != "" {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// BrowserCredentials returns what the browser should send to u: the
// --header and --cookie values on the target's site (Scope's domain), and,
// with session, the session's headers, cookies, and challenge credentials
// on the hosts it may go to, unless the browser signed in itself and holds
// the session already (BrowserHeld).
func (c *Client) BrowserCredentials(u *url.URL, session bool) BrowserCredentials {
	host := strings.ToLower(u.Hostname())
	out := BrowserCredentials{Headers: http.Header{}}
	if d := c.site(); d == "" || host == d || strings.HasSuffix(host, "."+d) {
		for k, vs := range c.opts.Headers {
			out.Headers[k] = append([]string(nil), vs...)
		}
		out.Cookie = c.opts.Cookie
	}
	s := c.session.Load()
	if !session || s == nil || s.BrowserHeld || (s.SendsTo != nil && !s.SendsTo(host)) {
		return out
	}
	for k, vs := range s.Headers {
		out.Headers[k] = append([]string(nil), vs...)
	}
	if s.Cookie != "" {
		out.Cookie = mergeCookies(s.Cookie, out.Cookie)
	}
	if ch := s.Challenge; ch != nil {
		out.User, out.Password = ch.User, ch.Password
	}
	return out
}

// SetSession sets the session sent with every later request.
func (c *Client) SetSession(s *Session) { c.session.Store(s) }

// Session returns the session sent with every request, or nil.
func (c *Client) Session() *Session { return c.session.Load() }

// Unwatched returns a context whose requests the session guard ignores:
// for checks that send altered credentials on purpose, whose rejections are
// not a lost session.
func Unwatched(ctx context.Context) context.Context {
	return context.WithValue(ctx, guardCtxKey{}, true)
}

type ownAuthKey struct{}

// OwnAuthorization returns a context whose requests keep the Authorization
// they set, where one of the session's scheme is otherwise taken for an
// older one and replaced: for checks that forge or alter it.
func OwnAuthorization(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownAuthKey{}, true)
}

// sessionCtxKey carries a session that replaces the client's for one
// request (WithSession).
type sessionCtxKey struct{}

// WithSession returns a context whose requests carry s instead of the
// client's session (nil: no session), for checks that compare sessions,
// such as one replayed after signing out. Such requests are not watched by
// the session guard, and s's secrets are redacted from their evidence.
func WithSession(ctx context.Context, s *Session) context.Context {
	return context.WithValue(context.WithValue(ctx, sessionCtxKey{}, &s), guardCtxKey{}, true)
}

// slowTimeout is how long a request marked Slow may take.
const slowTimeout = 90 * time.Second

type slowKey struct{}

// Slow marks a request the server may take long to answer, by design: a
// password reset that sends its email before it answers (Nextcloud takes
// most of a minute). It may take up to slowTimeout, or the client's own
// timeout if that is longer.
func Slow(ctx context.Context) context.Context { return context.WithValue(ctx, slowKey{}, true) }

// http2Key marks a request sent over HTTP/2 even in the clear (HTTP2).
type http2Key struct{}

// HTTP2 marks a request that must be sent over HTTP/2: gRPC. Over https
// it is anyway (ALPN); over http it's sent with prior knowledge (h2c).
func HTTP2(ctx context.Context) context.Context { return context.WithValue(ctx, http2Key{}, true) }

// PreferHTTP2 sends every cleartext request to host (host:port) over
// HTTP/2 with prior knowledge: a server that speaks nothing else (gRPC).
func (c *Client) PreferHTTP2(host string) { c.h2Hosts.Store(strings.ToLower(host), true) }

// HTTP2Only reports an error from a server that answered HTTP/1.1 with
// HTTP/2 frames (its SETTINGS frame): it speaks only HTTP/2, as gRPC
// servers do.
func HTTP2Only(err error) bool {
	return err != nil && strings.Contains(err.Error(), `malformed HTTP response "\x00\x00`)
}

// Decoder turns a response body that isn't text (a gRPC message) into text
// checks can read: what they match and the evidence shows. resp's trailers
// have been read.
type Decoder func(body []byte, resp *http.Response) []byte

type decoderKey struct{}

// WithDecoder returns a context whose responses' bodies are decoded with d;
// the bytes received are kept as Exchange.Raw.
func WithDecoder(ctx context.Context, d Decoder) context.Context {
	return context.WithValue(ctx, decoderKey{}, d)
}

// streamKey marks a request whose response body is handed back unread
// (Stream).
type streamKey struct{}

// Stream sends req as Do does (scope, the safety filter, the rate limit,
// the scan's headers and session, the trace) but returns as soon as the
// response's headers arrive, with Exchange.Response.Body open and
// Exchange.Body empty: for a stream of server-sent events, which a server
// keeps open. The caller reads the body and must close it. It may stay
// open up to the slow timeout (Slow).
func (c *Client) Stream(req *http.Request) (*Exchange, error) {
	ctx := context.WithValue(Slow(req.Context()), streamKey{}, true)
	return c.do(req.WithContext(ctx), 0)
}

type prepaidKey struct{}

// Together waits until the rate limit allows n requests at once (at most
// its burst), and returns a context whose requests don't wait on it again:
// the caller sends its n requests together, as a race condition test must,
// without going over the rate. It returns how many may go.
func (c *Client) Together(ctx context.Context, n int) (context.Context, int, error) {
	if c.limiter == nil {
		return context.WithValue(ctx, prepaidKey{}, true), n, nil
	}
	n = min(n, c.limiter.Burst())
	if err := c.limiter.WaitN(ctx, n); err != nil {
		return ctx, 0, err
	}
	return context.WithValue(ctx, prepaidKey{}, true), n, nil
}

// ownSignOutKey marks a sign-out of a session the check made (OwnSignOut).
type ownSignOutKey struct{}

// OwnSignOut returns a context for ending a session the check itself made
// (signing in as a default account it found): Options.Harmful doesn't hold
// its request, when the request carries that session (WithSession) and
// Options.SignsOut recognizes it as a sign-out. Nothing else gets past
// Harmful this way.
func OwnSignOut(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownSignOutKey{}, true)
}

// ownSignOut reports a request OwnSignOut lets through Harmful.
func (c *Client) ownSignOut(req *http.Request) bool {
	ctx := req.Context()
	if ctx.Value(ownSignOutKey{}) == nil || c.opts.SignsOut == nil || !c.opts.SignsOut(req.Method, req.URL) {
		return false
	}
	s, _ := ctx.Value(sessionCtxKey{}).(**Session)
	return s != nil && *s != nil
}

// anonymousCtxKey marks requests sent without any credentials (Anonymous).
type anonymousCtxKey struct{}

// Anonymous returns a context whose requests carry none of the scan's
// credentials: no session, no --cookie, no --header that looks like one
// (Authorization, tokens, keys), and no client certificate. Only the cookies the request sets
// itself are sent, as a browser sends a site's cookies and nothing else.
// The credentials are still redacted from evidence, and the requests are
// not watched by the session guard.
func Anonymous(ctx context.Context) context.Context {
	return context.WithValue(WithSession(ctx, nil), anonymousCtxKey{}, true)
}

// HasSession reports whether a session is set.
func (c *Client) HasSession() bool { return c.session.Load() != nil }

// OwnCookies returns the cookies every request carries (--cookie, and the
// session's), as a Cookie header value.
func (c *Client) OwnCookies() string {
	if s := c.session.Load(); s != nil {
		return mergeCookies(s.Cookie, c.opts.Cookie)
	}
	return c.opts.Cookie
}

// mergeCookies appends to header the cookies of extra whose names it does
// not already have (a probe's own cookie wins).
func mergeCookies(header, extra string) string {
	have := map[string]bool{}
	for _, part := range strings.Split(header, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			have[name] = true
		}
	}
	out := strings.TrimSpace(header)
	for _, part := range strings.Split(extra, ";") {
		part = strings.TrimSpace(part)
		name, _, ok := strings.Cut(part, "=")
		if !ok || have[name] {
			continue
		}
		have[name] = true
		if out != "" {
			out += "; "
		}
		out += part
	}
	return out
}

// ServerErrors returns error responses received during the scan, from
// every check including active probes, so that error pages triggered by
// payloads can be analyzed afterwards: up to 200 distinct 5xx responses,
// then up to 100 distinct 4xx responses with a body.
func (c *Client) ServerErrors() []*Exchange {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return append(append([]*Exchange(nil), c.serverErrors...), c.clientErrors...)
}

// Redirects returns redirects received during the scan, from every check,
// whose body is long enough to be more than a redirect's own text: up to
// 100, one per method and path.
func (c *Client) Redirects() []*Exchange {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return append([]*Exchange(nil), c.redirects...)
}

// maxRefused bounds the refusals (401, 403) a client retains.
const maxRefused = 100

// Refused returns GET requests the site refused (401, 403) during the
// scan, from every check, with the scan's own credentials: up to 100, one
// per path. Requests sent with another session, or none (WithSession,
// Anonymous: what another account, or a visitor, is refused), aren't
// kept: asked for again as the scan, they'd be served. Nor, once the scan
// has a session, are those sent before it had one (fetching the target
// before signing in): its credentials weren't what was refused.
func (c *Client) Refused() []*Exchange {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	signedIn := c.session.Load() != nil
	var out []*Exchange
	for _, r := range c.refused {
		if r.signed || !signedIn {
			out = append(out, r.ex)
		}
	}
	return out
}

// refusal is a refused GET, and whether it carried the scan's session.
type refusal struct {
	ex     *Exchange
	signed bool
}

// recordRefused keeps a GET the site refused (Refused); signed says it
// carried the scan's session.
func (c *Client) recordRefused(ex *Exchange, signed bool) {
	st := ex.Response.StatusCode
	if (st != http.StatusUnauthorized && st != http.StatusForbidden) || ex.Request.Method != http.MethodGet ||
		ex.Request.Context().Value(sessionCtxKey{}) != nil {
		return
	}
	key := ex.Request.URL.Scheme + "://" + ex.Request.URL.Host + ex.Request.URL.Path
	if signed {
		key += " signed"
	}
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.refusedSeen == nil {
		c.refusedSeen = map[string]bool{}
	}
	if c.refusedSeen[key] || len(c.refused) >= maxRefused {
		return
	}
	c.refusedSeen[key] = true
	c.refused = append(c.refused, refusal{ex: ex, signed: signed})
}

// recordRedirect keeps a redirect whose body is long (Redirects).
func (c *Client) recordRedirect(ex *Exchange) {
	st := ex.Response.StatusCode
	if st < 300 || st > 399 || st == http.StatusNotModified || len(ex.Body) < minRedirectBody || ex.Response.Header.Get("Location") == "" {
		return
	}
	key := ex.Request.Method + " " + ex.Request.URL.Scheme + "://" + ex.Request.URL.Host + ex.Request.URL.Path
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.redirectSeen == nil {
		c.redirectSeen = map[string]bool{}
	}
	if c.redirectSeen[key] || len(c.redirects) >= maxRedirects {
		return
	}
	c.redirectSeen[key] = true
	c.redirects = append(c.redirects, ex)
}

// maxCookieSets bounds the responses CookieSetters returns.
const maxCookieSets = 500

// CookieSetters returns the first response that set each cookie, by name,
// from every check: a form's answer sets cookies no page does.
func (c *Client) CookieSetters() []*Exchange {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return append([]*Exchange(nil), c.cookieSets...)
}

func (c *Client) recordCookies(ex *Exchange) {
	set := ex.Response.Header.Values("Set-Cookie")
	if len(set) == 0 {
		return
	}
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.cookieSeen == nil {
		c.cookieSeen = map[string]bool{}
	}
	added := false
	for _, raw := range set {
		name, _, _ := strings.Cut(raw, "=")
		if name = strings.TrimSpace(name); c.cookieSeen[name] || len(c.cookieSets) >= maxCookieSets {
			continue
		}
		c.cookieSeen[name] = true
		if !added {
			added = true
			c.cookieSets = append(c.cookieSets, ex)
		}
	}
}

// New creates a Client from options.
func New(opts Options) (*Client, error) {
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultOptions().MaxBodyBytes
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = scanTLS(opts.InsecureSkipVerify)
	tr.MaxIdleConnsPerHost = 16
	var pu *url.URL
	if opts.Proxy != "" {
		var err error
		if pu, err = parseProxy(opts.Proxy); err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	// No cookie jar: requests are independent so checks cannot affect each
	// other through server-set state. Auth state is supplied via options.
	hc := &http.Client{Transport: keepLocation{challengeTransport{base: tr, limit: opts.MaxBodyBytes}}, Timeout: opts.Timeout}
	if !opts.FollowRedirects {
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	slow := *hc
	slow.Timeout = max(opts.Timeout, slowTimeout)
	// HTTP/2 with prior knowledge, for gRPC over cleartext (h2c).
	tr2 := tr.Clone()
	tr2.Protocols = new(http.Protocols)
	tr2.Protocols.SetUnencryptedHTTP2(true)
	h2c := *hc
	h2c.Transport = keepLocation{challengeTransport{base: tr2, limit: opts.MaxBodyBytes}}
	c := &Client{hc: hc, slowHC: &slow, h2cHC: &h2c, baseTr: tr, opts: opts, proxy: pu, secrets: optionSecrets(opts)}
	c.certClients(tr, hc, &slow)
	c.tr.traceTo(opts.Trace)
	if opts.CreationBudget > 0 {
		c.budget = &creations{limit: opts.CreationBudget, made: map[string]int{}, pending: map[string]int{},
			seenIDs: map[string]map[string]bool{}, full: map[string]bool{}, edit: map[string]bool{}, heldBy: map[string]map[string]int{}}
	}
	if opts.RequestsPerSecond > 0 {
		burst := max(1, int(opts.RequestsPerSecond))
		c.limiter = rate.NewLimiter(rate.Limit(opts.RequestsPerSecond), burst)
		c.throttle.cap = rate.Limit(opts.RequestsPerSecond)
	}
	return c, nil
}

// Proxy returns the configured proxy, or nil.
func (c *Client) Proxy() *url.URL { return c.proxy }

// UserAgent returns the User-Agent the client sends.
func (c *Client) UserAgent() string { return c.opts.UserAgent }

// Headers returns the extra headers sent with every request.
func (c *Client) Headers() http.Header { return c.opts.Headers.Clone() }

// Cookie returns the Cookie header value sent with every request, or "".
func (c *Client) Cookie() string { return c.opts.Cookie }

// Account applies rate limiting to, and counts, a request the client does
// not send itself (a page load in a headless browser).
func (c *Client) Account(ctx context.Context) error {
	if err := c.throttle.wait(ctx); err != nil {
		return err
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return err
		}
	}
	c.count.Add(1)
	return nil
}

// OutOfScopeCount returns how many requests the URL scope refused.
func (c *Client) OutOfScopeCount() int64 { return c.outOfScope.Load() }

// HarmfulCount returns how many requests Options.Harmful held.
func (c *Client) HarmfulCount() int64 { return c.harmfulCount.Load() }

// AddSecrets adds credentials to redact from evidence (a password found
// while the scan runs).
func (c *Client) AddSecrets(v ...string) {
	c.secretsMu.Lock()
	defer c.secretsMu.Unlock()
	for _, s := range v {
		if s != "" && !slices.Contains(c.secrets, s) {
			c.secrets = append(c.secrets, s)
		}
	}
}

// noteHarmful records a write held as harmful, for its check: an endpoint
// (its IDs generalized) once.
func (c *Client) noteHarmful(req *http.Request) {
	if !writes(req.Method) {
		return
	}
	check, k := CheckOf(req.Context()), endpointKey(req.Method, req.URL.Path)
	c.harmfulMu.Lock()
	defer c.harmfulMu.Unlock()
	if c.harmfulBy == nil {
		c.harmfulBy = map[string]map[string]bool{}
	}
	if c.harmfulBy[check] == nil {
		c.harmfulBy[check] = map[string]bool{}
	}
	c.harmfulBy[check][k] = true
}

// HeldHarmful lists, for each check, the endpoints (method and path) its
// writes weren't sent to because they looked destructive.
func (c *Client) HeldHarmful() map[string][]string {
	c.harmfulMu.Lock()
	defer c.harmfulMu.Unlock()
	out := map[string][]string{}
	for check, by := range c.harmfulBy {
		out[check] = slices.Sorted(maps.Keys(by))
	}
	return out
}

// AddHarmful adds a rule to Options.Harmful's: a request it names fails
// with ErrHarmful and is never sent (the administration area's forms, once
// the scan is signed in and has found it).
func (c *Client) AddHarmful(f func(method string, u *url.URL) bool) {
	c.harmfulMu.Lock()
	defer c.harmfulMu.Unlock()
	var list []func(string, *url.URL) bool
	if p := c.harmful.Load(); p != nil {
		list = append(list, *p...)
	}
	list = append(list, f)
	c.harmful.Store(&list)
}

func (c *Client) isHarmful(method string, u *url.URL) bool {
	if c.opts.Harmful != nil && c.opts.Harmful(method, u) {
		return true
	}
	if p := c.harmful.Load(); p != nil {
		for _, f := range *p {
			if f(method, u) {
				return true
			}
		}
	}
	return false
}

// FailedCount returns the number of requests that got no response (a
// connection error or timeout), after retries.
func (c *Client) FailedCount() int64 { return c.failed.Load() }

// browserAccept is Chrome's Accept header for page loads.
const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"

// maxRetries bounds the retries of a request that failed in transport.
const maxRetries = 2

// retryable reports whether a request that failed with err may be sent
// again: never after a timeout (a slow server, or a time-based probe,
// would only be slowed further) or a cancellation; for requests that
// change nothing (GET, HEAD, OPTIONS), after any other transport error (a
// reset, a dropped connection); for others, only when the connection was
// never made, so the request can't have reached the server.
func retryable(req *http.Request, err error) bool {
	if req.Context().Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrOutOfScope) || errors.Is(err, ErrSignsOut) ||
		errors.Is(err, ErrHarmful) || errors.Is(err, ErrTargetDown) ||
		errors.Is(err, ErrCreationBudget) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// staleIdle is how long a keep-alive connection must have sat idle for an
// EOF on it to be the server having closed it meanwhile.
const staleIdle = 500 * time.Millisecond

// staleConnection reports whether a request failed because the keep-alive
// connection it was sent on, idle for a while, had been closed by the server
// (EOF before any response): the request never reached the server, so even
// one that changes something is sent again. WebLogic closes idle
// connections soon; Go's transport retries this itself only for requests
// that change nothing. A connection used at once and dropped (a server that
// read the request, then failed) isn't this: that request isn't resent.
func staleConnection(err error, idleBefore bool) bool {
	return idleBefore && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && !errors.Is(err, context.DeadlineExceeded)
}

// RequestCount returns the number of requests sent so far.
func (c *Client) RequestCount() int64 { return c.count.Load() }

// Exchange is a completed request/response pair with the body already read.
type Exchange struct {
	secrets     []string // redacted from evidence
	Request     *http.Request
	RequestBody []byte
	Response    *http.Response
	Body        []byte
	// Raw is the body as received when a Decoder turned it into Body.
	Raw       []byte
	Truncated bool
	// Duration is the time from sending the request to reading the body,
	// excluding any wait imposed by the client's rate limiter.
	Duration time.Duration
}

// Get is a convenience wrapper for a GET request.
func (c *Client) Get(ctx context.Context, rawURL string) (*Exchange, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// Do sends req and reads the (bounded) response body. The request body, if
// any, is buffered so it can be recorded as evidence.
func (c *Client) Do(req *http.Request) (*Exchange, error) {
	return c.do(req, c.opts.MaxBodyBytes)
}

// DoWithLimit is Do with a different bound on the response body, for data
// that is larger than pages (such as certificate revocation lists).
func (c *Client) DoWithLimit(req *http.Request, limit int64) (*Exchange, error) {
	return c.do(req, limit)
}

func (c *Client) do(req *http.Request, limit int64) (*Exchange, error) {
	c.restoreFirst(req)
	start := time.Now()
	// Putting a record back makes none, and is never held for the budget.
	restoring := req.Context().Value(restoringKey{}) != nil || req.Context().Value(noBudgetKey{}) != nil
	if !restoring && (!c.budget.allowsTerms(req) || !c.budget.allows(req)) { // allows reserves an operation's call: last
		c.record(req, nil, ErrCreationBudget, start)
		return nil, ErrCreationBudget
	}
	ex, err := c.send(req, limit)
	if errors.Is(err, ErrThrottled) {
		countThrottled(req.Context())
	}
	if err == nil {
		ex = c.settle(ex, limit)
	}
	if !restoring {
		c.budget.record(req, ex)
	}
	c.record(req, ex, err, start)
	return ex, err
}

func (c *Client) send(req *http.Request, limit int64) (*Exchange, error) {
	if !c.opts.Scope.Allows(req.URL) {
		c.outOfScope.Add(1)
		return nil, ErrOutOfScope
	}
	ctx := req.Context()
	if c.opts.SignsOut != nil && c.sessionOf(ctx) != nil && ctx.Value(sessionCtxKey{}) == nil &&
		ctx.Value(anonymousCtxKey{}) == nil && c.opts.SignsOut(req.Method, req.URL) {
		return nil, ErrSignsOut
	}
	if (c.harmful.Load() != nil || c.opts.Harmful != nil) && !c.ownSignOut(req) {
		if c.isHarmful(req.Method, req.URL) {
			c.harmfulCount.Add(1)
			c.noteHarmful(req)
			return nil, ErrHarmful
		}
	}
	if c.isConsumed(req.Method, req.URL.Path) && ctx.Value(guardCtxKey{}) == nil {
		c.harmfulCount.Add(1)
		return nil, ErrConsumedByViewing
	}
	if err := c.healthGate(ctx); err != nil {
		return nil, err
	}
	if ctx.Value(guardCtxKey{}) == nil && c.slow.hold(pathKey(req)) {
		return nil, ErrTooSlow
	}
	if err := c.throttle.waitPath(ctx, pathKey(req)); err != nil {
		return nil, err
	}
	if err := c.throttle.wait(ctx); err != nil {
		return nil, err
	}
	if c.limiter != nil && ctx.Value(prepaidKey{}) == nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}

	var reqBody []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("reading request body: %w", err)
		}
		reqBody = b
		req.Body = io.NopCloser(bytes.NewReader(b))
		req.ContentLength = int64(len(b))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}

	if req.Header.Get("User-Agent") == "" && c.opts.UserAgent != "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	anonymous := ctx.Value(anonymousCtxKey{}) != nil
	for k, vs := range c.opts.Headers {
		if req.Header.Get(k) == "" && (!anonymous || !sensitiveHeader.MatchString(k)) {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
	}
	if c.opts.Cookie != "" && !anonymous {
		req.Header.Set("Cookie", mergeCookies(req.Header.Get("Cookie"), c.opts.Cookie))
	}
	baseHeader := req.Header.Clone() // without the session, for a retry after signing in again
	// Requests the guard makes itself (a check, a retry) are not watched;
	// others wait while the guard signs in again.
	gen := -1
	if gs := c.guardOf(ctx); gs != nil && ctx.Value(guardCtxKey{}) == nil {
		c.renewIfDue(ctx, gs)
		gs.mu.Lock()
		gen = gs.gen
		gs.mu.Unlock()
	}
	// A value that would break the session goes without it.
	apart := false
	if gs := c.guardOf(ctx); gs != nil && !anonymous && gs.poisons(req, reqBody) && ctx.Value(sessionCtxKey{}) == nil {
		apart, gen = true, -1
		if h := withoutCookies(req.Header.Get("Cookie"), gs.g.CookieNames); h != "" {
			req.Header.Set("Cookie", h)
		} else {
			req.Header.Del("Cookie")
		}
	} else if gs != nil && gen >= 0 {
		gs.sending(req, baseHeader, reqBody, gen)
	}
	c.secretsMu.RLock()
	secrets := slices.Clone(c.secrets)
	c.secretsMu.RUnlock()
	s := c.sessionOf(ctx)
	if override, ok := ctx.Value(sessionCtxKey{}).(**Session); ok {
		if cur := s; cur != nil {
			secrets = append(secrets, cur.Secrets...) // still redacted, though not sent
		}
		s = *override
	}
	// A form collected in an earlier session carries that session's
	// anti-forgery token: the current one goes in its place.
	// (A retry after signing in again too: the guard's own requests.)
	if gs := c.guardOf(ctx); gs != nil && len(reqBody) > 0 && !anonymous && ctx.Value(sessionCtxKey{}) == nil {
		if fresh := gs.freshTokens(reqBody, req.Header.Get("Content-Type")); !bytes.Equal(fresh, reqBody) {
			reqBody = fresh
			req.Body = io.NopCloser(bytes.NewReader(fresh))
			req.ContentLength = int64(len(fresh))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(fresh)), nil }
		}
	}
	if apart && s != nil {
		secrets = append(secrets, s.Secrets...)
		s = nil
	}
	if s != nil && s.SendsTo != nil && !s.SendsTo(req.URL.Hostname()) {
		secrets = append(secrets, s.Secrets...)
		s = nil
	}
	if s != nil {
		if s.Cookie != "" {
			req.Header.Set("Cookie", mergeCookies(req.Header.Get("Cookie"), s.Cookie))
		}
		for k, vs := range s.Headers {
			if req.Header.Get(k) == "" || ctx.Value(ownAuthKey{}) == nil && staleAuthorization(k, req.Header.Get(k), vs) {
				req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
			}
		}
		secrets = append(secrets, s.Secrets...)
		if s.Challenge != nil {
			req = req.WithContext(withChallenge(req.Context(), s.Challenge))
		}
	}

	// A browser's Accept headers, unless the check, --header, or the session
	// set them: a Chrome User-Agent without them is a
	// common bot signal (challenge pages instead of the site), and some
	// frameworks answer a request without Accept differently.
	if _, set := req.Header["Accept"]; !set {
		req.Header.Set("Accept", browserAccept)
	}
	if _, set := req.Header["Accept-Language"]; !set {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	hc := c.hc
	if ctx.Value(slowKey{}) != nil && c.slowHC != nil {
		hc = c.slowHC
	}
	_, h2Only := c.h2Hosts.Load(strings.ToLower(req.URL.Host))
	if (ctx.Value(http2Key{}) != nil || h2Only) && req.URL.Scheme == "http" && c.h2cHC != nil {
		hc = c.h2cHC
	}
	if req.URL.Scheme == "https" && c.certHC != nil && c.ClientCertFor(req.URL.Host) && !anonymous { // no credentials: no certificate either
		hc = c.certHC
		if ctx.Value(slowKey{}) != nil {
			hc = c.certSlowHC
		}
	}
	if o, ok := ctx.Value(certOverrideKey{}).(certOverride); ok {
		hc = c.overrideClient(o, hc)
	}
	answered := besideOthers(ctx)
	defer answered()
	c.count.Add(1)
	start := time.Now()
	// Whether the request went on a keep-alive connection that had sat idle:
	// one the server closed meanwhile fails with EOF before the request
	// reaches it.
	var idle atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { idle.Store(i.Reused && i.WasIdle && i.IdleTime >= staleIdle) },
	}))
	resp, err := hc.Do(req) //nolint:gosec,bodyclose // requesting scan URLs is this client's purpose; each body is closed, in the throttle loop or below
	for attempt := 1; err != nil && attempt <= maxRetries && (retryable(req, err) || staleConnection(err, idle.Load())); attempt++ {
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt*attempt) * 300 * time.Millisecond):
		}
		if c.limiter != nil {
			if werr := c.limiter.Wait(ctx); werr != nil {
				break
			}
		}
		if reqBody != nil {
			req.Body = io.NopCloser(bytes.NewReader(reqBody))
		}
		c.count.Add(1)
		start = time.Now()
		resp, err = hc.Do(req) //nolint:gosec,bodyclose // as above
	}
	// Refused as one too many: wait as the target asks, slower, and ask
	// again (see throttle).
	for tries, strikes := 1, 0; err == nil && refusedAsTooMany(resp); tries++ {
		did, cut := c.throttle.hit(resp, start)
		c.recordRefusal(req, resp, start, did)
		// Every path paused for this one's refusal, none other answering
		// lately: the site's root tells whether the limit is the site's, or
		// this path's alone.
		if u := c.throttle.probeFor(pathKey(req), req); u != "" {
			if preq, err := http.NewRequestWithContext(context.WithValue(ctx, guardCtxKey{}, true), http.MethodGet, u, nil); err == nil {
				if presp, err := hc.Do(preq); err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(presp.Body, 64<<10))
					_ = presp.Body.Close()
					if !refusedAsTooMany(presp) {
						c.throttle.localize(pathKey(req))
					}
				}
			}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if !cut {
			strikes++
		}
		if strikes > throttleRetries || tries >= maxThrottleTries || c.throttle.givenUp(pathKey(req)) {
			c.throttle.gaveUp.Add(1)
			c.throttle.giveUpPath(pathKey(req))
			return nil, ErrThrottled
		}
		// Its own pause is long (a route's export limit, Retry-After: 60):
		// this request gets no answer, and its caller (a crawl) goes on.
		// The path is tried again after the pause.
		if c.throttle.pausedLong(pathKey(req)) {
			c.throttle.deferred.Add(1)
			return nil, ErrThrottled
		}
		if werr := c.throttle.waitPath(ctx, pathKey(req)); werr != nil {
			return nil, werr
		}
		if werr := c.throttle.wait(ctx); werr != nil {
			return nil, werr
		}
		if reqBody != nil {
			req.Body = io.NopCloser(bytes.NewReader(reqBody))
		}
		c.count.Add(1)
		start = time.Now()
		resp, err = hc.Do(req) //nolint:gosec // as above
	}
	c.noteSlow(ctx, pathKey(req), time.Since(start))
	if err != nil {
		if ctx.Err() == nil {
			c.failed.Add(1)
			c.healthRecord(ctx, req.URL.String(), true)
		}
		return nil, err
	}
	restoreLocation(resp)
	c.throttle.answered(pathKey(req))
	c.healthRecord(ctx, "", false)
	if ctx.Value(streamKey{}) != nil {
		return &Exchange{secrets: secrets, Request: req, RequestBody: reqBody, Response: resp, Duration: time.Since(start)}, nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	answered() // what follows may send more
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("reading response body: %w", err)
	}
	truncated := int64(len(body)) > limit
	if truncated {
		body = body[:limit]
	}
	var raw []byte
	if d, ok := ctx.Value(decoderKey{}).(Decoder); ok && d != nil {
		raw, body = body, d(body, resp)
	}
	ex := &Exchange{
		Raw:         raw,
		secrets:     secrets,
		Request:     req,
		RequestBody: reqBody,
		Response:    resp,
		Body:        body,
		Truncated:   truncated,
		Duration:    time.Since(start),
	}
	c.recordServerError(ex)
	c.recordRedirect(ex)
	c.recordCookies(ex)
	c.recordRefused(ex, s != nil)
	c.watchConsumed(ex)
	if gen >= 0 && c.observe(ctx, ex, gen) {
		return c.do(retryRequest(req, baseHeader, reqBody), limit)
	}
	c.restoreAfter(ctx, ex)
	return ex, nil
}

// errorSignature identifies an error page's kind: a hash of its first 512
// bytes, without digits (line numbers, times) or the request's own
// parameter values (payloads echoed back).
func errorSignature(ex *Exchange) string {
	b := ex.Body[:min(len(ex.Body), 512)]
	text := string(b)
	for _, vs := range ex.Request.URL.Query() {
		for _, v := range vs {
			if len(v) >= 3 {
				text = strings.ReplaceAll(text, v, "")
			}
		}
	}
	text = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, text)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// recordServerError keeps error responses (5xx, and 4xx with a body:
// frameworks answer malformed input with a 400 and a stack trace, as
// yawast-ng's checks of every probe response saw) for the error checks.
// Responses that look like one already kept (the same status and
// errorSignature) are skipped, so a flood of one error doesn't crowd out the others.
func (c *Client) recordServerError(ex *Exchange) {
	st := ex.Response.StatusCode
	if st < 400 || (st < 500 && len(ex.Body) == 0) {
		return
	}
	sig := strconv.Itoa(st) + "|" + errorSignature(ex)
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.errorKinds == nil {
		c.errorKinds = map[string]bool{}
	}
	if c.errorKinds[sig] {
		return
	}
	c.errorKinds[sig] = true
	if st >= 500 && len(c.serverErrors) < maxServerErrors {
		c.serverErrors = append(c.serverErrors, ex)
	}
	if st < 500 && len(c.clientErrors) < maxClientErrors {
		c.clientErrors = append(c.clientErrors, ex)
	}
}

// staleAuthorization reports whether a request's Authorization is the
// app's own session token of the session's scheme (Bearer), captured from
// its browser earlier (a single-page app's API request, made a point): the
// session's current token replaces it, as the captured one expires
// (Directus's, in minutes). Another scheme (an API key) is the request's.
func staleAuthorization(name, have string, session []string) bool {
	if !strings.EqualFold(name, "Authorization") || len(session) == 0 || have == session[0] {
		return false
	}
	scheme := func(v string) string { s, _, _ := strings.Cut(strings.TrimSpace(v), " "); return strings.ToLower(s) }
	return scheme(have) == scheme(session[0])
}
