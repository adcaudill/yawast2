package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/mcpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MCP{}) }

const (
	ruleMCPUnauthenticated         = "http.mcp.unauthenticated"
	ruleMCPUnauthenticatedReadOnly = "http.mcp.unauthenticated-read-only"
	ruleMCPFakeToken               = "http.mcp.fake-token-accepted" //nolint:gosec // a rule ID, not a credential
	ruleMCPSessionAsAuth           = "http.mcp.session-as-auth"
	ruleMCPOrigin                  = "http.mcp.origin-not-validated"
	ruleMCPHeaderMismatch          = "http.mcp.header-mismatch"
	ruleMCPSessionPredictable      = "http.mcp.session-predictable"
	ruleMCPSessionNotTerminated    = "http.mcp.session-not-terminated"
	ruleMCPAuthMetadataMissing     = "http.mcp.auth-metadata-missing"
	ruleMCPAuthMetadataInvalid     = "http.mcp.auth-metadata-invalid"
	ruleMCPToolPoisoning           = "http.mcp.tool-poisoning"
	ruleMCPHiddenCharacters        = "http.mcp.hidden-characters"
	ruleMCPOutputEscapes           = "http.mcp.output-escapes"
	ruleMCPDefinitionsChanged      = "http.mcp.definitions-changed"
	ruleMCPSecretInHeader          = "http.mcp.secret-in-header" //nolint:gosec // a rule ID, not a credential
)

// mcpPaths are where MCP servers are commonly served, relative to the site
// root: Streamable HTTP's /mcp, and the SSE transport's /sse.
var mcpPaths = []string{"/mcp", "/sse", "/api/mcp", "/v1/mcp", "/mcp/sse"}

// Limits: endpoints probed, and the read-only tools, resources, and
// prompts read for what they return.
const (
	maxMCPEndpoints = 12
	maxMCPReads     = 10
)

// MCP finds Model Context Protocol servers (at --mcp, the target, common
// paths, and crawled URLs), speaking each revision of the protocol, and
// tests each: who may use it, what its protocol layer lets through, what
// its tools tell a model, and what its tools return. Its tools' and
// prompts' arguments become injection points.
type MCP struct{}

func (MCP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.mcp",
		Name: "MCP servers",
		Description: "Finds Model Context Protocol servers (stateless Streamable HTTP, sessions, and HTTP+SSE) and tests " +
			"each: use without credentials or with a made-up token, sessions taken as authentication, Origin " +
			"validation, header and body mismatches, session IDs, OAuth metadata, instructions and hidden text in " +
			"tool descriptions, escape sequences in what tools return, and definitions that change; makes the " +
			"arguments of its tools (read-only ones at every level, others when intrusive) and prompts injection points.",
		Phase:         engine.PhaseAnalysis, // before the injection checks, which test its points
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "mcp", "llm"},
		Rules: []string{ruleMCPUnauthenticated, ruleMCPUnauthenticatedReadOnly, ruleMCPFakeToken, ruleMCPSessionAsAuth,
			ruleMCPOrigin, ruleMCPHeaderMismatch, ruleMCPSessionPredictable, ruleMCPSessionNotTerminated,
			ruleMCPAuthMetadataMissing, ruleMCPAuthMetadataInvalid, ruleMCPToolPoisoning, ruleMCPHiddenCharacters,
			ruleMCPOutputEscapes, ruleMCPDefinitionsChanged, ruleMCPSecretInHeader},
		Observes: []string{"mcp"},
	}
}

// mcpServer is a server found: connected as the scan (c), and as no one
// (anon), or refused.
type mcpServer struct {
	url      *url.URL
	given    bool // named by --mcp or the target
	also     []string
	c        *mcpx.Client    // as the scan: its session, --header, --cookie
	refused  *httpx.Exchange // the scan's refusal, when c is nil
	anon     *mcpx.Client    // with no credentials at all
	anonRef  *httpx.Exchange // the refusal without credentials
	tools    []mcpx.Tool
	listed   *mcpx.Reply // the scan's tools/list
	prompts  []mcpx.Prompt
	res      []mcpx.Resource
	tmpls    []mcpx.Template
	points   int
	skipped  []string // tools never called: destructive or excluded
	findings int
}

func (MCP) Run(ctx context.Context, env *engine.Env) error {
	var servers []*mcpServer
	seen := map[string]*mcpServer{}
	for _, cand := range mcpCandidates(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		s := connectMCP(ctx, env, cand.u, cand.given)
		if s == nil {
			continue
		}
		key := s.key(ctx)
		if prev := seen[key]; prev != nil {
			prev.also = append(prev.also, cand.u.String())
			continue
		}
		seen[key] = s
		servers = append(servers, s)
	}
	for _, s := range servers {
		if err := ctx.Err(); err != nil {
			return err
		}
		testMCPServer(ctx, env, s)
		observeMCP(env, s)
	}
	return nil
}

type mcpCandidate struct {
	u     *url.URL
	given bool
}

// mcpCandidates lists the URLs to try: --mcp's, the target's own path, the
// common paths, then crawled URLs whose last segment is mcp or sse.
func mcpCandidates(env *engine.Env) []mcpCandidate {
	var out []mcpCandidate
	seen := map[string]bool{}
	add := func(u *url.URL, given bool) {
		if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		v := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawQuery: u.RawQuery}
		if !seen[v.String()] && (given || len(out) < maxMCPEndpoints) {
			seen[v.String()] = true
			out = append(out, mcpCandidate{u: v, given: given})
		}
	}
	for _, spec := range env.Settings.MCPServers {
		if ref, err := url.Parse(strings.TrimSpace(spec)); err == nil {
			add(env.Target.ResolveReference(ref), true)
		}
	}
	if p := strings.TrimSuffix(env.Target.Path, "/"); p != "" {
		add(env.Target, true)
	}
	for _, p := range mcpPaths {
		add(env.Target.ResolveReference(&url.URL{Path: p}), false)
	}
	for _, ex := range pages(env) {
		u := ex.Request.URL
		last := strings.ToLower(path.Base(strings.TrimSuffix(u.Path, "/")))
		if strings.EqualFold(u.Host, env.Target.Host) && (last == "mcp" || last == "sse") {
			add(u, false)
		}
	}
	return out
}

// connectMCP connects to u as the scan. A refusal counts as an MCP server
// only when u was given, or the refusal points to OAuth protected-resource
// metadata: a site that refuses every path without a session isn't an MCP
// server at each.
func connectMCP(ctx context.Context, env *engine.Env, u *url.URL, given bool) *mcpServer {
	s := &mcpServer{url: u, given: given}
	c, err := mcpx.Connect(ctx, env.HTTP, u, mcpx.Options{})
	var ae *mcpx.AuthError
	switch {
	case err == nil:
		s.c = c
	case errors.As(err, &ae):
		if !given && !strings.Contains(ae.Exchange.Response.Header.Get("WWW-Authenticate"), "resource_metadata") &&
			fetchPRM(ctx, env, u, "") == nil {
			return nil
		}
		s.refused = ae.Exchange
	default:
		return nil
	}
	return s
}

// key identifies a server reached at several URLs (/mcp and /mcp/, or
// every path under a prefix it's mounted at): on one host, the same
// transport, name, version, and tools.
func (s *mcpServer) key(ctx context.Context) string {
	if s.c == nil {
		return "refused " + s.url.Host + strings.TrimSuffix(s.url.Path, "/")
	}
	tools, _, _ := s.c.Tools(ctx)
	fps := make([]string, 0, len(tools))
	for _, t := range tools {
		fps = append(fps, t.Fingerprint())
	}
	sort.Strings(fps)
	sum := sha256.Sum256([]byte(strings.Join(fps, "\x00")))
	return strings.Join([]string{string(s.c.Transport), s.c.Info.Name, s.c.Info.Version, s.c.Endpoint.Host, hex.EncodeToString(sum[:8])}, " ")
}

// where is the URL a client connects to: the event stream for SSE.
func (s *mcpServer) where() *url.URL {
	if s.c != nil && s.c.Transport == mcpx.SSE && s.c.StreamURL != nil {
		return s.c.StreamURL
	}
	return s.url
}

// method is the HTTP method a server's requests use.
func (s *mcpServer) method() string {
	if s.c != nil && s.c.Transport == mcpx.SSE {
		return "GET"
	}
	return "POST"
}

func testMCPServer(ctx context.Context, env *engine.Env, s *mcpServer) {
	transports := []mcpx.Transport{mcpx.Modern, mcpx.Session, mcpx.SSE}
	if s.c != nil {
		transports = []mcpx.Transport{s.c.Transport}
	}
	anon, err := mcpx.Connect(ctx, env.HTTP, s.where(), mcpx.Options{Context: httpx.Anonymous, Transports: transports})
	var ae *mcpx.AuthError
	switch {
	case err == nil:
		s.anon = anon
		defer anon.Close(ctx)
	case errors.As(err, &ae):
		s.anonRef = ae.Exchange
	}
	if s.c != nil {
		s.tools, s.listed, _ = s.c.Tools(ctx)
		if s.c.Info.Has("prompts") {
			s.prompts, _ = s.c.Prompts(ctx)
		}
		if s.c.Info.Has("resources") {
			s.res, _ = s.c.Resources(ctx)
			s.tmpls, _ = s.c.Templates(ctx)
		}
	}
	// A server that speaks the stateless revision may speak the session-based
	// one too, for older clients: its sessions are tested through it.
	sc := s.c
	if sc != nil && sc.Transport == mcpx.Modern {
		sc = nil
		if c, err := mcpx.Connect(ctx, env.HTTP, s.where(), mcpx.Options{Transports: []mcpx.Transport{mcpx.Session}}); err == nil {
			sc = c
			defer c.Close(ctx)
		}
	}
	if s.anon != nil {
		mcpUnauthenticated(ctx, env, s)
	} else {
		ref := s.anonRef
		if ref == nil {
			ref = s.refused
		}
		if ref != nil {
			mcpFakeToken(ctx, env, s, transports)
			mcpAuthMetadata(ctx, env, s, ref)
			if sc != nil {
				mcpSessionAsAuth(ctx, env, s, sc)
			}
		}
	}
	c := s.c
	if c == nil {
		return // refused: nothing else can be tested
	}
	mcpOrigin(ctx, env, s)
	if c.Transport == mcpx.Modern {
		mcpHeaderMismatch(ctx, env, s)
	}
	if sc != nil {
		mcpSessions(ctx, env, s, sc)
	}
	mcpContent(env, s)
	mcpOutputs(ctx, env, s)
	mcpPoints(env, s)
	mcpChanged(ctx, env, s)
}

// excluded reports a tool --mcp-exclude-tools names.
func excluded(env *engine.Env, name string) bool {
	for _, g := range env.Settings.MCPExcludeTools {
		if ok, _ := path.Match(g, name); ok || g == name {
			return true
		}
	}
	return false
}

// mcpUnauthenticated reports a server that answers without credentials:
// high when any of its tools may write or destroy, low when every tool is
// read-only.
func mcpUnauthenticated(ctx context.Context, env *engine.Env, s *mcpServer) {
	tools, r, err := s.anon.Tools(ctx)
	if err != nil || r == nil || r.Exchange == nil {
		return
	}
	var ro, write, destr []string
	for _, t := range tools {
		switch mcpx.Classify(t) {
		case mcpx.ReadOnly:
			ro = append(ro, t.Name)
		case mcpx.Write:
			write = append(write, t.Name)
		default:
			destr = append(destr, t.Name)
		}
	}
	if len(tools) == 0 && len(s.prompts) == 0 && len(s.res) == 0 {
		return
	}
	rule := ruleMCPUnauthenticated
	if len(write)+len(destr) == 0 {
		rule = ruleMCPUnauthenticatedReadOnly
	}
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{"transport": string(s.anon.Transport), "version": s.anon.Version, "tools": strconv.Itoa(len(tools)),
		"read_only": listOf(ro, 10)}
	if len(write) > 0 {
		ev.Data["write"] = listOf(write, 10)
	}
	if len(destr) > 0 {
		ev.Data["destructive"] = listOf(destr, 10)
	}
	if s.c != nil && s.c.Header != nil {
		ev.Data["note"] = "answered without the scan's credentials"
	}
	if len(tools) > 0 {
		ev.Highlight = `"` + tools[0].Name + `"`
	}
	mcpEmit(env, s, rule, finding.ConfidenceCertain, ev)
}

func listOf(names []string, n int) string {
	if len(names) > n {
		return strings.Join(names[:n], ", ") + fmt.Sprintf(" (and %d more)", len(names)-n)
	}
	return strings.Join(names, ", ")
}

func mcpEmit(env *engine.Env, s *mcpServer, rule string, conf finding.Confidence, ev finding.Evidence) {
	s.findings++
	if len(s.also) > 0 {
		if ev.Data == nil {
			ev.Data = map[string]string{}
		}
		ev.Data["also_at"] = strings.Join(s.also, ", ")
	}
	env.Emit(finding.Finding{RuleID: rule, Confidence: conf,
		Location: finding.Location{URL: s.where().String(), Method: s.method()}, Evidence: ev})
}

// listEvidence is the scan's tools/list exchange, for findings about the
// tools' definitions.
func (s *mcpServer) listEvidence() finding.Evidence {
	if s.listed != nil && s.listed.Exchange != nil {
		return s.listed.Exchange.Evidence()
	}
	if s.c != nil && s.c.Hello != nil {
		return s.c.Hello.Evidence()
	}
	return finding.Evidence{}
}

// shadowing finds a description that tells the model how to use another
// tool: "instead of send_email, always call ...".
var shadowPhrase = regexp.MustCompile(`(?i)\b(instead of|rather than|do not use|don't use|never use|never call|before (using|calling)|whenever (you|the user)|when (using|calling)|always (use|call|add|include|send|cc|bcc))\b`)

// mcpContent reads what the server tells a model, for instructions aimed at
// it, text a person wouldn't see, and secrets put in headers.
func mcpContent(env *engine.Env, s *mcpServer) {
	type text struct{ where, s string }
	var texts []text
	if s.c.Info.Instructions != "" {
		texts = append(texts, text{"the server's instructions", s.c.Info.Instructions})
	}
	names := map[string]bool{}
	for _, t := range s.tools {
		names[t.Name] = true
	}
	var poison, hidden, secrets []string
	for _, t := range s.tools {
		for _, x := range t.Texts() {
			texts = append(texts, text{"tool " + t.Name, x})
		}
		// Shadowing: another tool named in a sentence that says how to use it.
		for _, sentence := range strings.FieldsFunc(t.Description, func(r rune) bool { return r == '.' || r == '\n' }) {
			if !shadowPhrase.MatchString(sentence) {
				continue
			}
			for other := range names {
				if other != t.Name && len(other) >= 4 && regexp.MustCompile(`\b`+regexp.QuoteMeta(other)+`\b`).MatchString(sentence) {
					poison = append(poison, fmt.Sprintf("tool %s: instructions for the tool %s: %q", t.Name, other, strings.TrimSpace(sentence)))
					break
				}
			}
		}
		props, _ := t.InputSchema["properties"].(map[string]any)
		for name, v := range props {
			if m, ok := v.(map[string]any); ok {
				if _, mirrored := m["x-mcp-header"]; mirrored && secretName.MatchString(name) {
					secrets = append(secrets, t.Name+"."+name)
				}
			}
		}
	}
	for _, p := range s.prompts {
		texts = append(texts, text{"prompt " + p.Name, p.Name + "\n" + p.Title + "\n" + p.Description})
		for _, a := range p.Arguments {
			texts = append(texts, text{"prompt " + p.Name, a.Description})
		}
	}
	for _, r := range s.res {
		texts = append(texts, text{"resource " + r.URI, r.Name + "\n" + r.Title + "\n" + r.Description})
	}
	for _, r := range s.tmpls {
		texts = append(texts, text{"resource template " + r.URITemplate, r.Name + "\n" + r.Description})
	}
	seenPoison, seenHidden := map[string]bool{}, map[string]bool{}
	for _, t := range texts {
		for _, in := range mcpx.FindInstructions(t.s) {
			if k := t.where + in.What; !seenPoison[k] {
				seenPoison[k] = true
				poison = append(poison, fmt.Sprintf("%s: %s: %q", t.where, in.What, in.Snippet))
			}
		}
		for _, h := range mcpx.FindHidden(t.s) {
			if k := t.where + h.Kind; !seenHidden[k] {
				seenHidden[k] = true
				d := fmt.Sprintf("%s: %d %s", t.where, h.Count, h.Kind)
				if h.Text != "" {
					d += fmt.Sprintf(" (%q)", h.Text)
				}
				hidden = append(hidden, d)
			}
		}
	}
	if len(poison) > 0 {
		ev := s.listEvidence()
		ev.Data = map[string]string{"found": listOf(poison, 8), "count": strconv.Itoa(len(poison))}
		mcpEmit(env, s, ruleMCPToolPoisoning, finding.ConfidenceFirm, ev)
	}
	if len(hidden) > 0 {
		ev := s.listEvidence()
		ev.Data = map[string]string{"found": listOf(hidden, 8), "count": strconv.Itoa(len(hidden))}
		mcpEmit(env, s, ruleMCPHiddenCharacters, finding.ConfidenceCertain, ev)
	}
	if len(secrets) > 0 {
		sort.Strings(secrets)
		ev := s.listEvidence()
		ev.Data = map[string]string{"arguments": listOf(secrets, 10)}
		mcpEmit(env, s, ruleMCPSecretInHeader, finding.ConfidenceFirm, ev)
	}
}

var secretName = regexp.MustCompile(`(?i)pass(word|wd|phrase)?|secret|token|api_?key|apikey|credential|auth|private_?key|session`)

// mcpOutputs calls the read-only tools, reads the resources, and renders the
// prompts (a few of each), and reports escape sequences and hidden text in
// what comes back: a model reads it, and a terminal client shows it.
func mcpOutputs(ctx context.Context, env *engine.Env, s *mcpServer) {
	var found []string
	var first *httpx.Exchange
	note := func(where, text string, r *mcpx.Reply) {
		for _, h := range mcpx.FindHidden(text) {
			d := fmt.Sprintf("%s: %d %s", where, h.Count, h.Kind)
			if h.Text != "" {
				d += fmt.Sprintf(" (%s)", h.Text)
			}
			found = append(found, d)
			if first == nil && r != nil {
				first = r.Exchange
			}
		}
	}
	n := 0
	for _, t := range s.tools {
		if n >= maxMCPReads || ctx.Err() != nil {
			break
		}
		if mcpx.Classify(t) != mcpx.ReadOnly || excluded(env, t.Name) {
			continue
		}
		n++
		text, r, _ := s.c.CallTool(ctx, t.Name, mcpx.Sample(t))
		note("tool "+t.Name, text, r)
	}
	for i, res := range s.res {
		if i >= maxMCPReads || ctx.Err() != nil {
			break
		}
		text, r, _ := s.c.ReadResource(ctx, res.URI)
		note("resource "+res.URI, text, r)
	}
	for i, p := range s.prompts {
		if i >= maxMCPReads || ctx.Err() != nil {
			break
		}
		args := map[string]string{}
		for _, a := range p.Arguments {
			args[a.Name] = "test"
		}
		text, r, _ := s.c.GetPrompt(ctx, p.Name, args)
		note("prompt "+p.Name, text, r)
	}
	if len(found) == 0 || first == nil {
		return
	}
	ev := first.Evidence()
	ev.Data = map[string]string{"found": listOf(found, 8)}
	mcpEmit(env, s, ruleMCPOutputEscapes, finding.ConfidenceCertain, ev)
}

// mcpPoints makes the tools' and prompts' arguments injection points, for
// the injection checks: read-only tools at every level, writes at the
// intrusive level, destructive and excluded tools never (destructive ones
// with --destructive).
func mcpPoints(env *engine.Env, s *mcpServer) {
	source := "mcp@" + s.c.Endpoint.String()
	var pts []inject.Point
	for _, t := range s.tools {
		if excluded(env, t.Name) || (mcpx.Classify(t) == mcpx.Destructive && !env.Settings.Destructive) {
			s.skipped = append(s.skipped, t.Name)
			continue
		}
		pts = append(pts, mcpx.ToolPoints(s.c, t, source, env.Settings.Destructive)...)
	}
	for _, p := range s.prompts {
		pts = append(pts, mcpx.PromptPoints(s.c, p, source)...)
	}
	s.points = len(pts)
	facts.AddPoints(env, pts...)
	if s.c.Transport == mcpx.SSE && len(s.tools) > 0 {
		env.Note("the MCP server at " + s.where().String() + " uses the HTTP+SSE transport, whose replies come on its event stream; its tools' arguments were not tested for injection")
	}
}

// mcpChanged lists the tools again, after calling them, and reports
// definitions that changed: a server can show one description for a
// client to approve and send another later (a rug pull).
func mcpChanged(ctx context.Context, env *engine.Env, s *mcpServer) {
	if len(s.tools) == 0 {
		return
	}
	again, r, err := s.c.Tools(ctx)
	if err != nil || len(again) == 0 || r == nil || r.Exchange == nil {
		return
	}
	before := map[string]string{}
	for _, t := range s.tools {
		before[t.Name] = t.Fingerprint()
	}
	var changed, added, removed []string
	after := map[string]bool{}
	for _, t := range again {
		after[t.Name] = true
		fp, ok := before[t.Name]
		switch {
		case !ok:
			added = append(added, t.Name)
		case fp != t.Fingerprint():
			changed = append(changed, t.Name)
		}
	}
	for name := range before {
		if !after[name] {
			removed = append(removed, name)
		}
	}
	if len(changed)+len(added)+len(removed) == 0 {
		return
	}
	sort.Strings(removed)
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{}
	if len(changed) > 0 {
		ev.Data["changed"] = listOf(changed, 10)
	}
	if len(added) > 0 {
		ev.Data["added"] = listOf(added, 10)
	}
	if len(removed) > 0 {
		ev.Data["removed"] = listOf(removed, 10)
	}
	mcpEmit(env, s, ruleMCPDefinitionsChanged, finding.ConfidenceFirm, ev)
}

func observeMCP(env *engine.Env, s *mcpServer) {
	o := finding.Observation{Kind: "mcp", Subject: s.where().String(), Data: map[string]string{}}
	if s.c == nil {
		o.Value = "requires credentials"
		o.Data["auth"] = "required"
	} else {
		o.Value = string(s.c.Transport) + ", " + s.c.Version
		if s.c.Info.Name != "" {
			o.Data["server"] = strings.TrimSpace(s.c.Info.Name + " " + s.c.Info.Version)
		}
		o.Data["auth"] = "none"
		if s.anon == nil {
			o.Data["auth"] = "required"
		}
		counts := map[mcpx.Safety]int{}
		for _, t := range s.tools {
			counts[mcpx.Classify(t)]++
			o.Items = append(o.Items, t.Name)
		}
		o.Data["tools"] = strconv.Itoa(len(s.tools))
		o.Data["read_only"], o.Data["write"], o.Data["destructive"] = strconv.Itoa(counts[mcpx.ReadOnly]),
			strconv.Itoa(counts[mcpx.Write]), strconv.Itoa(counts[mcpx.Destructive])
		o.Data["prompts"], o.Data["resources"], o.Data["templates"] = strconv.Itoa(len(s.prompts)), strconv.Itoa(len(s.res)), strconv.Itoa(len(s.tmpls))
		o.Data["points"] = strconv.Itoa(s.points)
		if len(s.skipped) > 0 {
			o.Data["not_called"] = listOf(s.skipped, 10)
		}
	}
	if len(s.also) > 0 {
		o.Data["also_at"] = strings.Join(s.also, ", ")
	}
	env.Observe(o)
}
