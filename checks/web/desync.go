package web

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(Desync{})
	engine.Register(DesyncConfirm{})
}

const (
	ruleDesyncPause  = "http.desync.pause"
	ruleDesyncClient = "http.desync.client"
)

// Timing for the desync checks.
var (
	// desyncPauseWait is how long a request whose body never comes waits
	// for an answer: longer than the usual servers' body timeouts (Apache
	// httpd's Timeout is 60s).
	desyncPauseWait = 75 * time.Second
	// desyncImmediate: an answer sooner than this didn't wait for the body.
	desyncImmediate = time.Second
	// desyncOpenWait is how long a connection must stay open after an
	// answer to count as kept open.
	desyncOpenWait = 2 * time.Second
	// maxDesyncPaths bounds the endpoints tried, at once.
	maxDesyncPaths = 4
)

// Desync finds pause-based desync: a server that, when a request's body
// doesn't come, answers once its own timeout passes and keeps the
// connection open, so the body sent after the answer is read as a new
// request (Apache httpd before 2.4.53 with its core Timeout,
// CVE-2022-22720; Varnish before 7.0.2 on synthetic responses,
// CVE-2022-23959). A browser can be made to do this on its own connection
// (client-side), and a front end that forwards the rest of a body later
// does it on a connection it shares between visitors.
//
// The request announces a body and sends none: nothing that could reach
// another visitor's request is ever sent. It is tried on the endpoints
// where servers answer for themselves (the target, a redirect, a static
// file, a missing file), at once. A server that answered only after
// waiting, without closing the connection (or saying it would), is
// reported. A server that answers at once (as nginx does, discarding the
// body as it arrives) isn't: telling that apart from one that doesn't
// discard it (a client-side desync) needs the body sent, which
// http.desync.confirm does at --level dangerous.
type Desync struct{}

func (Desync) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.desync",
		Name: "Pause-based desync",
		Description: "Sends requests that announce a body and never send it to endpoints where servers answer for " +
			"themselves, and reports servers that answer once their timeout passes and keep the connection open, " +
			"so a body sent later would be read as a new request.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Escalates:     []engine.Escalation{{Level: engine.Dangerous, Adds: "Gives way to http.desync.confirm, which runs the same probes and confirms what they find."}},
		Tags:          []string{"smuggling", "desync", "deployment"},
		Rules:         []string{ruleDesyncPause},
	}
}

// DesyncConfirm confirms desynchronization by sending what a desync needs
// on the scan's own connection: after a paused request's answer, the body
// (a complete GET of a random path); and, for servers that answer a POST
// at once, a body that is itself a complete GET of a random path. Either
// time, a GET of the target follows on the same connection: when its
// answer is the random path's, the server read the body as a request.
//
// If a front end in front of the server shares its connections between
// visitors, that extra request is on a shared connection, and another
// visitor could get its answer: so this runs only at --level dangerous,
// for test systems.
type DesyncConfirm struct{}

func (DesyncConfirm) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.desync.confirm",
		Name: "Desync confirmation (client-side and pause-based)",
		Description: "At --level dangerous: sends a GET of a random path as the body of requests the server answered " +
			"without reading their body, and a GET of the target after it on the same connection, and reports servers " +
			"that answer the follow-up with the random path's response (client-side and pause-based desync).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Dangerous,
		Tags:          []string{"smuggling", "desync", "deployment"},
		Rules:         []string{ruleDesyncPause, ruleDesyncClient},
	}
}

func (Desync) Run(ctx context.Context, env *engine.Env) error {
	if env.Allows(engine.Dangerous) {
		return nil // http.desync.confirm runs the same probes, and confirms them
	}
	return desyncRun(ctx, env, false)
}

func (DesyncConfirm) Run(ctx context.Context, env *engine.Env) error {
	if !env.Allows(engine.Dangerous) {
		return nil // the scan's level is checked when it is planned; this is the backstop
	}
	return desyncRun(ctx, env, true)
}

func desyncRun(ctx context.Context, env *engine.Env, confirm bool) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	paths := desyncPaths(env)
	results := make([]pauseResult, len(paths))
	var wg sync.WaitGroup
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = pauseProbe(ctx, env, p, confirm)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	pauseFound, clientFound := false, false
	for _, r := range results {
		switch {
		case r.paused() && !pauseFound:
			if f := r.finding(env); f != nil {
				pauseFound = true
				env.Emit(*f)
			}
		case confirm && r.immediate() && !clientFound:
			if f := clientDesync(ctx, env, r.path); f != nil {
				clientFound = true
				env.Emit(*f)
			}
		}
	}
	return nil
}

// desyncPaths returns endpoints servers often answer themselves: the
// target, a redirect (one the crawl followed, or a crawled directory
// without its slash), one of the site's static files, and a static file
// that doesn't exist.
func desyncPaths(env *engine.Env) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] && len(out) < maxDesyncPaths {
			seen[p] = true
			out = append(out, p)
		}
	}
	target := env.Target.EscapedPath()
	if target == "" {
		target = "/"
	}
	add(target)
	held := &facts.Held{}
	var redirect, dir, static string
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if !sameHost(env.Target, u) || held.Hold(env, http.MethodPost, u.Path, inject.HazardOf(http.MethodPost, u, inject.Signals{})) {
			continue
		}
		if st := ex.Response.StatusCode; redirect == "" && st >= 300 && st < 400 && u.EscapedPath() != target {
			redirect = u.EscapedPath() // a redirect the crawl followed
		}
		if dir == "" && strings.HasSuffix(u.Path, "/") && u.Path != "/" && ex.Response.StatusCode == http.StatusOK {
			dir = strings.TrimSuffix(u.EscapedPath(), "/") // the server redirects it to the slash
		}
		if static == "" && isHTML(ex) {
			for _, f := range []string{"/favicon.ico", "/robots.txt"} {
				if bytes.Contains(ex.Body, []byte(f)) {
					static = f
				}
			}
		}
	}
	held.Note(env, "were not sent desync probes")
	if redirect != "" {
		add(redirect)
	} else {
		add(dir)
	}
	if static == "" {
		static = "/robots.txt"
	}
	add(static)
	add("/yw" + strings.ToLower(inject.Letters(8)) + ".css")
	return out
}

// desyncConn is a connection of the scan's own, for requests sent as
// written and read back in order.
type desyncConn struct {
	net.Conn
	br *bufio.Reader
}

func desyncDial(ctx context.Context, env *engine.Env) (*desyncConn, error) {
	if err := env.HTTP.Account(ctx); err != nil {
		return nil, err
	}
	c, err := env.HTTP.Dial(ctx, env.Target)
	if err != nil {
		return nil, err
	}
	return &desyncConn{Conn: c, br: bufio.NewReader(c)}, nil
}

// desyncAnswer is a response, read whole.
type desyncAnswer struct {
	status int
	header http.Header
	close  bool
	body   []byte
}

// read reads one response, body included, waiting at most wait.
func (c *desyncConn) read(wait time.Duration) (*desyncAnswer, error) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return &desyncAnswer{status: resp.StatusCode, header: resp.Header, close: resp.Close, body: body}, err
}

// open reports whether the server kept the connection open after a: it
// didn't say it would close it, and didn't, for desyncOpenWait.
func (c *desyncConn) open(a *desyncAnswer) bool {
	if a.close {
		return false
	}
	_ = c.SetReadDeadline(time.Now().Add(desyncOpenWait))
	_, err := c.br.Peek(1)
	var ne net.Error
	return err == nil || (errors.As(err, &ne) && ne.Timeout())
}

// desyncPost is a POST of path announcing a body of cl bytes.
func desyncPost(env *engine.Env, path string, cl int) string {
	return "POST " + path + " HTTP/1.1\r\nHost: " + env.Target.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() +
		"\r\nAccept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(cl) +
		"\r\nConnection: keep-alive\r\n\r\n"
}

// pauseResult is the answer to a request whose body never came.
type pauseResult struct {
	path      string
	request   string
	cl        int
	ans       *desyncAnswer
	took      time.Duration
	kept      bool
	confirmed *desyncProof // the body, sent at --level dangerous, was read as a request
}

func (r pauseResult) immediate() bool { return r.ans != nil && r.took < desyncImmediate && r.kept }
func (r pauseResult) paused() bool    { return r.ans != nil && r.took >= desyncImmediate && r.kept }

// desyncProof is a request sent where a body belonged, and what the
// server answered on the same connection.
type desyncProof struct {
	smuggled, followUp string
	ans                *desyncAnswer
}

// desyncSmuggle is the body sent at --level dangerous: a complete,
// harmless GET of a random path, which a server that reads it as a
// request answers with that path's response.
func desyncSmuggle(env *engine.Env) string {
	return "GET /yw" + strings.ToLower(inject.Letters(10)) + " HTTP/1.1\r\nHost: " + env.Target.Host + "\r\n\r\n"
}

// pauseProbe sends path's headers announcing a body, and waits.
func pauseProbe(ctx context.Context, env *engine.Env, path string, confirm bool) pauseResult {
	r := pauseResult{path: path}
	c, err := desyncDial(ctx, env)
	if err != nil {
		return r
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	smuggle := desyncSmuggle(env)
	r.cl = len(smuggle)
	r.request = desyncPost(env, path, r.cl)
	start := time.Now()
	if _, err := c.Write([]byte(r.request)); err != nil {
		return r
	}
	ans, err := c.read(desyncPauseWait)
	if err != nil {
		return r
	}
	r.ans, r.took = ans, time.Since(start)
	r.kept = c.open(ans)
	env.Log.Debug("desync pause probe", "path", path, "status", ans.status, "took", r.took, "kept", r.kept)
	if confirm && r.paused() {
		r.confirmed = desyncProve(ctx, env, c, smuggle)
	}
	return r
}

// desyncBaselines are the answers to a GET of the target and of a random
// path: different, or the proof can't tell them apart.
type desyncBaselines struct {
	target, random string
	tStatus, rStat int
	tBody, rBody   []byte
}

func desyncBaseline(ctx context.Context, env *engine.Env, smuggled string) (desyncBaselines, bool) {
	random := strings.Fields(smuggled)[1]
	b := desyncBaselines{target: env.Target.EscapedPath(), random: random}
	if b.target == "" {
		b.target = "/"
	}
	t, err1 := env.HTTP.Get(httpx.Unwatched(ctx), (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: b.target}).String())
	rr, err2 := env.HTTP.Get(httpx.Unwatched(ctx), (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: random}).String())
	if err1 != nil || err2 != nil {
		return b, false
	}
	b.tStatus, b.tBody, b.rStat, b.rBody = t.Response.StatusCode, t.Body, rr.Response.StatusCode, rr.Body
	return b, b.tStatus != b.rStat
}

// desyncProve sends smuggle (where the body belonged) and a GET of the
// target on c, and returns the proof when the follow-up's answer is the
// smuggled request's.
func desyncProve(ctx context.Context, env *engine.Env, c *desyncConn, smuggle string) *desyncProof {
	base, ok := desyncBaseline(ctx, env, smuggle)
	if !ok {
		return nil
	}
	follow := "GET " + base.target + " HTTP/1.1\r\nHost: " + env.Target.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() + "\r\n\r\n"
	if _, err := c.Write([]byte(smuggle + follow)); err != nil {
		return nil
	}
	ans, err := c.read(10 * time.Second)
	if err != nil || ans.status != base.rStat || ans.status == base.tStatus {
		return nil
	}
	return &desyncProof{smuggled: smuggle, followUp: follow, ans: ans}
}

// clientDesync sends a POST of path whose body is a complete GET of a
// random path, and a GET of the target after it, on one connection: a
// server that answered without reading the body reads it as a request,
// and the follow-up gets its answer.
func clientDesync(ctx context.Context, env *engine.Env, path string) *finding.Finding {
	c, err := desyncDial(ctx, env)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	smuggle := desyncSmuggle(env)
	base, ok := desyncBaseline(ctx, env, smuggle)
	if !ok {
		return nil
	}
	post := desyncPost(env, path, len(smuggle))
	if _, err := c.Write([]byte(post + smuggle)); err != nil {
		return nil
	}
	first, err := c.read(10 * time.Second)
	if err != nil || first.close {
		return nil
	}
	follow := "GET " + base.target + " HTTP/1.1\r\nHost: " + env.Target.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() + "\r\n\r\n"
	if _, err := c.Write([]byte(follow)); err != nil {
		return nil
	}
	ans, err := c.read(10 * time.Second)
	if err != nil || ans.status != base.rStat || ans.status == base.tStatus {
		return nil
	}
	u := (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: path}).String()
	ev := finding.Evidence{
		Request:  &finding.HTTPMessage{Method: http.MethodPost, URL: u, Headers: map[string][]string{"Content-Length": {strconv.Itoa(len(smuggle))}}, Body: smuggle},
		Response: first.message(),
		Payload:  post + smuggle,
		Data: map[string]string{
			"shown": "the server answered the POST without reading its body, and read the body (a GET of " + base.random +
				") as the next request: the GET of " + base.target + " sent after it on the same connection got " + base.random +
				"'s answer (" + strconv.Itoa(ans.status) + ", where " + base.target + " is " + strconv.Itoa(base.tStatus) + ")",
			"smuggled": base.random,
		},
		Related: []finding.Exchange{{Label: "The GET of " + base.target + " on the same connection, answered as " + base.random,
			Request:  &finding.HTTPMessage{Method: http.MethodGet, URL: (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: base.target}).String()},
			Response: ans.message()}},
	}
	desyncH2Note(env, ev.Data)
	return &finding.Finding{RuleID: ruleDesyncClient, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodPost}, Evidence: ev}
}

func (a *desyncAnswer) message() *finding.HTTPMessage {
	m := &finding.HTTPMessage{Status: a.status, Headers: a.header.Clone()}
	body := a.body
	if len(body) > 2048 {
		body, m.Truncated = body[:2048], true
	}
	m.Body = strings.ToValidUTF8(string(body), "\uFFFD")
	return m
}

// desyncH2Note notes when the site offers HTTP/2, which browsers use
// instead of HTTP/1.1: a browser-driven attack then needs another way to
// make it speak HTTP/1.1.
func desyncH2Note(env *engine.Env, data map[string]string) {
	if env.Target.Scheme != "https" {
		return
	}
	if v, ok := engine.Get(env.KB, http2Offered); ok && v {
		data["http2"] = "the site offers HTTP/2, which browsers use: a browser-driven attack needs it to speak HTTP/1.1 (to an endpoint or host that doesn't offer HTTP/2)"
	}
}

func (r pauseResult) finding(env *engine.Env) *finding.Finding {
	u := (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: r.path}).String()
	data := map[string]string{
		"waited": r.took.Round(time.Second).String(),
		"shown": "the request announced a body that never came; the server answered after " + r.took.Round(time.Second).String() +
			" and kept the connection open, so a body sent after its answer would be read as a new request",
	}
	conf := finding.ConfidenceFirm
	ev := finding.Evidence{
		Request:  &finding.HTTPMessage{Method: http.MethodPost, URL: u, Headers: map[string][]string{"Content-Length": {strconv.Itoa(r.cl)}}},
		Response: r.ans.message(),
		Payload:  r.request,
		Data:     data,
	}
	if p := r.confirmed; p != nil {
		conf = finding.ConfidenceCertain
		random := strings.Fields(p.smuggled)[1]
		data["shown"] += "; it did: after the answer, a GET of " + random + " sent as the body, and a GET after it, got " +
			random + "'s answer (" + strconv.Itoa(p.ans.status) + ")"
		ev.Related = []finding.Exchange{{Label: "After the answer: the body (a GET of " + random + ") and a GET of the target, answered as " + random,
			Request: &finding.HTTPMessage{Method: http.MethodGet, URL: u, Body: p.smuggled + p.followUp}, Response: p.ans.message()}}
	}
	desyncH2Note(env, data)
	return &finding.Finding{RuleID: ruleDesyncPause, Confidence: conf, Location: finding.Location{URL: u, Method: http.MethodPost}, Evidence: ev}
}
