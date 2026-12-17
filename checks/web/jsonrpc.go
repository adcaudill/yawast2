package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/errmsg"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/jsonrpc"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JSONRPC{}) }

const (
	ruleRPCPrivileged      = "http.jsonrpc.privileged-exposed"
	ruleRPCDiscovery       = "http.jsonrpc.discovery-exposed"
	ruleRPCUnauthenticated = "http.jsonrpc.unauthenticated"
	ruleRPCUnauthService   = "http.jsonrpc.unauthenticated-service"
	ruleRPCFakeToken       = "http.jsonrpc.fake-token-accepted" //nolint:gosec // a rule ID, not a credential
	ruleRPCErrorDetails    = "http.jsonrpc.error-details"
	ruleRPCCORS            = "http.jsonrpc.cors"
	ruleRPCBatch           = "http.jsonrpc.batch-unlimited"

	maxRPCEndpoints = 12
	maxRPCMethods   = 40
	rpcBatchSize    = 20
)

// rpcPaths are where JSON-RPC endpoints are commonly served.
var rpcPaths = []string{"/rpc", "/jsonrpc", "/json-rpc", "/api/rpc", "/api/jsonrpc", "/api/v1/rpc", "/api_jsonrpc.php",
	"/zabbix/api_jsonrpc.php", "/json"}

// JSONRPC finds JSON-RPC endpoints (--jsonrpc, the target, common paths, and
// the calls the site's pages make) and tests each: products whose open RPC
// hands out control (Ethereum clients' admin and debug namespaces, aria2
// without a secret, Kodi, Bitcoin Core), method lists published, which
// methods answer without credentials or with a made-up token, error details,
// CORS, and batching where there are sign-in methods to guess at. The
// parameters of the methods an OpenRPC document describes become injection
// points (the site's own calls already are, through discovery.render).
type JSONRPC struct{}

func (JSONRPC) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.jsonrpc",
		Name: "JSON-RPC services",
		Description: "Finds JSON-RPC endpoints at --jsonrpc, the target, common paths, and the calls the site's pages make, and tests " +
			"each: products whose open RPC gives control (Ethereum clients' admin and debug namespaces, aria2 without a " +
			"secret, Kodi, Bitcoin Core), published method lists (OpenRPC, system.listMethods), methods that answer without " +
			"credentials or with a made-up token, error details, CORS, and batching beside sign-in methods; makes the " +
			"parameters of methods an OpenRPC document describes injection points.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "jsonrpc"},
		After:         []string{"discovery.render"},
		Rules: []string{ruleRPCPrivileged, ruleRPCDiscovery, ruleRPCUnauthenticated, ruleRPCUnauthService, ruleRPCFakeToken,
			ruleRPCErrorDetails, ruleRPCCORS, ruleRPCBatch},
		Observes: []string{"jsonrpc"},
	}
}

type rpcServer struct {
	c         *jsonrpc.Client
	probe     *jsonrpc.Reply
	discovery *jsonrpc.Discovery
	captured  []jsonrpc.Method
	product   string
	points    int
	skipped   []string
}

func (JSONRPC) Run(ctx context.Context, env *engine.Env) error {
	type cand struct {
		u        *url.URL
		captured []jsonrpc.Method
	}
	cands := map[string]*cand{}
	var order []string
	add := func(u *url.URL) *cand {
		v := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawQuery: u.RawQuery}
		k := v.String()
		if c := cands[k]; c != nil {
			return c
		}
		c := &cand{u: v}
		cands[k] = c
		order = append(order, k)
		return c
	}
	for _, spec := range env.Settings.JSONRPCServers {
		if ref, err := url.Parse(strings.TrimSpace(spec)); err == nil {
			add(env.Target.ResolveReference(ref))
		}
	}
	reqs, _ := engine.Get(env.KB, facts.APIRequests)
	for _, r := range reqs {
		m, ok := jsonrpc.FromBody(r.Body)
		u, err := url.Parse(r.URL)
		if !ok || err != nil || !strings.EqualFold(u.Host, env.Target.Host) {
			continue
		}
		c := add(u)
		c.captured = append(c.captured, m)
	}
	add(env.Target)
	for _, p := range rpcPaths {
		add(env.Target.ResolveReference(&url.URL{Path: p}))
	}
	var servers []*rpcServer
	for _, k := range order {
		if len(servers) >= maxRPCEndpoints || ctx.Err() != nil {
			break
		}
		cand := cands[k]
		c, r, err := jsonrpc.Probe(ctx, env.HTTP, cand.u)
		if err != nil {
			continue
		}
		servers = append(servers, &rpcServer{c: c, probe: r, captured: cand.captured})
	}
	rpcTransmission(ctx, env)
	for _, s := range servers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.discovery = s.c.Discover(ctx)
		rpcProducts(ctx, env, s)
		rpcProductByName(s)
		rpcDiscoveryExposed(ctx, env, s)
		rpcAuth(ctx, env, s)
		rpcErrors(ctx, env, s)
		rpcCORS(ctx, env, s)
		rpcBatch(ctx, env, s)
		rpcPoints(env, s)
		observeRPC(env, s)
	}
	return nil
}

func rpcExcluded(env *engine.Env, name string) bool {
	for _, g := range env.Settings.JSONRPCExcludeMethods {
		if ok, _ := path.Match(g, name); ok || g == name {
			return true
		}
	}
	return false
}

// methods are the server's methods: discovered, then captured.
func (s *rpcServer) methods() []jsonrpc.Method {
	var out []jsonrpc.Method
	have := map[string]bool{}
	if s.discovery != nil {
		for _, m := range s.discovery.Methods {
			if !have[m.Name] && !strings.HasPrefix(m.Name, "rpc.") && !strings.HasPrefix(m.Name, "system.") {
				have[m.Name] = true
				out = append(out, m)
			}
		}
	}
	for _, m := range s.captured {
		if !have[m.Name] {
			have[m.Name] = true
			out = append(out, m)
		}
	}
	if len(out) > maxRPCMethods {
		out = out[:maxRPCMethods]
	}
	return out
}

func rpcEmit(env *engine.Env, s *rpcServer, rule string, conf finding.Confidence, ev finding.Evidence) {
	env.Emit(finding.Finding{RuleID: rule, Confidence: conf, Location: finding.Location{URL: s.c.URL.String(), Method: "POST"},
		Evidence: ev})
}

// rpcProduct is a product whose open JSON-RPC hands out control, found by
// a harmless call.
type rpcProduct struct {
	name, method string
	// judge reads the call's result: the product's version, and what's
	// open (empty when nothing more than its public face is).
	judge func(ctx context.Context, c *jsonrpc.Client, result json.RawMessage) (version, open string)
}

var rpcProducts_ = []rpcProduct{
	{"Ethereum client", "web3_clientVersion", func(ctx context.Context, c *jsonrpc.Client, res json.RawMessage) (string, string) {
		var v string
		_ = json.Unmarshal(res, &v)
		var mods map[string]string
		if r, err := c.Call(ctx, "rpc_modules", nil); err == nil && r.Result != nil {
			_ = json.Unmarshal(r.Result, &mods)
		}
		var priv []string
		for _, ns := range []string{"admin", "debug", "personal", "miner", "clique", "parity_set", "trace"} {
			if _, ok := mods[ns]; ok {
				priv = append(priv, ns)
			}
		}
		open := ""
		if len(priv) > 0 {
			open = "the " + strings.Join(priv, ", ") + " namespaces (peers, node configuration, tracing, accounts)"
		}
		if r, err := c.Call(ctx, "eth_accounts", []any{}); err == nil && r.Result != nil {
			var accts []string
			if json.Unmarshal(r.Result, &accts) == nil && len(accts) > 0 {
				if open != "" {
					open += "; "
				}
				open += strconv.Itoa(len(accts)) + " account(s) the node holds keys for (eth_accounts), which eth_sendTransaction spends from if unlocked"
			}
		}
		return v, open
	}},
	{"aria2", "aria2.getVersion", func(_ context.Context, _ *jsonrpc.Client, res json.RawMessage) (string, string) {
		var v struct {
			Version string `json:"version"`
		}
		_ = json.Unmarshal(res, &v)
		return v.Version, "every method, without --rpc-secret: anyone can make it download any URL into any folder it can write (aria2.addUri's dir), and change its options"
	}},
	{"Kodi", "JSONRPC.Version", func(_ context.Context, _ *jsonrpc.Client, res json.RawMessage) (string, string) {
		var v struct {
			Version struct{ Major, Minor, Patch int } `json:"version"`
		}
		_ = json.Unmarshal(res, &v)
		return fmt.Sprintf("JSON-RPC %d.%d.%d", v.Version.Major, v.Version.Minor, v.Version.Patch),
			"its control API without a password: playback, files, settings, add-ons (Addons.ExecuteAddon), and shutdown"
	}},
	{"Bitcoin Core", "getblockchaininfo", func(_ context.Context, _ *jsonrpc.Client, res json.RawMessage) (string, string) {
		var v struct {
			Chain string `json:"chain"`
		}
		if json.Unmarshal(res, &v) != nil || v.Chain == "" {
			return "", ""
		}
		return "chain " + v.Chain, "its RPC without credentials: wallet methods (sendtoaddress, dumpprivkey) and node control (stop)"
	}},
}

// rpcProducts identifies products by a harmless call each, without any
// credentials, and reports those that answered with control open.
func rpcProducts(ctx context.Context, env *engine.Env, s *rpcServer) {
	anon := s.c.Clone(nil, httpx.Anonymous)
	for _, p := range rpcProducts_ {
		r, err := anon.Call(ctx, p.method, nil)
		if err != nil {
			continue
		}
		// A refusal names the product only where a method that doesn't exist
		// was answered as such: the server looks methods up before it checks
		// the caller.
		if r.Refused() && s.product == "" && s.probe.NotFound() {
			s.product = p.name + " (wants credentials)"
			continue
		}
		if r.Result == nil || r.NotFound() {
			continue
		}
		version, open := p.judge(ctx, anon, r.Result)
		if version == "" && open == "" {
			continue
		}
		s.product = strings.TrimSpace(p.name + " " + version)
		if open == "" {
			return
		}
		ev := r.Exchange.Evidence()
		ev.Data = map[string]string{"product": s.product, "open": open, "method": p.method}
		rpcEmit(env, s, ruleRPCPrivileged, finding.ConfidenceCertain, ev)
		return
	}
}

// rpcProductByName names a product from its methods' names, for a server
// that refuses every call but lists its methods (aria2 with a secret).
func rpcProductByName(s *rpcServer) {
	if s.product != "" || s.discovery == nil {
		return
	}
	for _, m := range s.discovery.Methods {
		for prefix, name := range map[string]string{"aria2.": "aria2", "eth_": "Ethereum client", "JSONRPC.": "Kodi"} {
			if strings.HasPrefix(m.Name, prefix) {
				s.product = name + " (wants credentials)"
				return
			}
		}
	}
}

// rpcTransmission looks for Transmission's RPC (/transmission/rpc), whose
// checks run in order (address, authentication, host, session): a 409 with
// its session header means the call passed authentication. A second call
// with the header (session-get, which reads settings) shows it answering.
func rpcTransmission(ctx context.Context, env *engine.Env) {
	u := env.Target.ResolveReference(&url.URL{Path: "/transmission/rpc"})
	body := []byte(`{"method":"session-get","arguments":{"fields":["version","download-dir"]}}`)
	post := func(sid string) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodPost, u.String(), strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if sid != "" {
			req.Header.Set("X-Transmission-Session-Id", sid)
		}
		return env.HTTP.Do(req)
	}
	ex, err := post("")
	sid := ""
	if err == nil {
		sid = ex.Response.Header.Get("X-Transmission-Session-Id")
	}
	if err != nil || ex.Response.StatusCode != http.StatusConflict || sid == "" {
		return
	}
	ex2, err := post(sid)
	var res struct {
		Result    string `json:"result"`
		Arguments struct {
			Version string `json:"version"`
		} `json:"arguments"`
	}
	if err != nil || ex2.Response.StatusCode != http.StatusOK || json.Unmarshal(ex2.Body, &res) != nil || res.Result != "success" {
		return
	}
	ev := ex2.Evidence()
	ev.Data = map[string]string{"product": strings.TrimSpace("Transmission " + res.Arguments.Version), "method": "session-get",
		"open": "its RPC without a password: anyone can add torrents and URLs, choose the folder they're saved in, and change its settings"}
	env.Emit(finding.Finding{RuleID: ruleRPCPrivileged, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: "POST"}, Evidence: ev})
}

// rpcDiscoveryExposed reports a method list handed to anyone, without
// credentials.
func rpcDiscoveryExposed(ctx context.Context, env *engine.Env, s *rpcServer) {
	if s.discovery == nil || len(s.discovery.Methods) == 0 || s.product != "" {
		return // a known product's methods are no secret (aria2 lists them without its secret)
	}
	d := s.c.Clone(nil, httpx.Anonymous).Discover(ctx) // to anyone, not only the scan's account
	if d == nil || len(d.Methods) == 0 {
		return
	}
	var ev finding.Evidence
	switch {
	case d.Reply != nil && d.Reply.Exchange != nil:
		ev = d.Reply.Exchange.Evidence()
	case d.Doc != nil:
		ev = d.Doc.Evidence()
	default:
		return
	}
	names := make([]string, 0, len(d.Methods))
	for _, m := range d.Methods {
		names = append(names, m.Name)
	}
	ev.Data = map[string]string{"source": d.Source, "methods": listOf(names, 15), "count": strconv.Itoa(len(names))}
	rpcEmit(env, s, ruleRPCDiscovery, finding.ConfidenceCertain, ev)
}

// rpcAuth calls the read-only methods without any credentials: some
// refusing while others answer means the others skip authentication; a
// made-up bearer token is tried on one that refused.
func rpcAuth(ctx context.Context, env *engine.Env, s *rpcServer) {
	anon := s.c.Clone(nil, httpx.Anonymous)
	var ran, refused []string
	var ranFirst, refusedFirst *jsonrpc.Reply
	var refusedMethod jsonrpc.Method
	for _, m := range s.methods() {
		if ctx.Err() != nil {
			return
		}
		if jsonrpc.Classify(m.Name) != jsonrpc.ReadOnly || rpcExcluded(env, m.Name) {
			continue
		}
		var params any
		if m.Known {
			params = m.Sample()
		}
		r, err := anon.Call(ctx, m.Name, params)
		if err != nil && (r == nil || r.Exchange == nil || !r.Refused()) {
			continue
		}
		switch {
		case r.Refused():
			refused = append(refused, m.Name)
			if refusedFirst == nil {
				refusedFirst, refusedMethod = r, m
			}
		case r.Ran():
			ran = append(ran, m.Name)
			if ranFirst == nil {
				ranFirst = r
			}
		}
	}
	switch {
	case len(ran) > 0 && len(refused) > 0:
		ev := ranFirst.Exchange.Evidence()
		ev.Data = map[string]string{"answered": listOf(ran, 10), "refused": listOf(refused, 10)}
		rpcEmit(env, s, ruleRPCUnauthenticated, finding.ConfidenceFirm, ev)
	case len(ran) > 0 && s.product == "": // a product is reported as such
		ev := ranFirst.Exchange.Evidence()
		ev.Data = map[string]string{"answered": listOf(ran, 10)}
		rpcEmit(env, s, ruleRPCUnauthService, finding.ConfidenceFirm, ev)
	}
	if refusedFirst == nil {
		return
	}
	claims, _ := json.Marshal(map[string]any{"sub": "yawast", "exp": time.Now().Add(time.Hour).Unix()})
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
	var params any
	if refusedMethod.Known {
		params = refusedMethod.Sample()
	}
	for _, tok := range []struct{ what, value string }{{"a random token", mcpRandom(24)}, {"an unsigned JWT (alg none)", jwt}} {
		r, err := s.c.Clone(http.Header{"Authorization": {"Bearer " + tok.value}}, httpx.Anonymous).Call(ctx, refusedMethod.Name, params)
		if err != nil || !r.Ran() {
			continue
		}
		ev := r.Exchange.Evidence()
		ev.Data = map[string]string{"token": tok.what, "method": refusedMethod.Name}
		rpcEmit(env, s, ruleRPCFakeToken, finding.ConfidenceCertain, ev)
		return
	}
}

// rpcErrors calls the read-only methods with known parameters (as the
// scan), their text parameters set to punctuation, and reports errors
// whose message or data give away the implementation.
func rpcErrors(ctx context.Context, env *engine.Env, s *rpcServer) {
	rules := errmsg.Default()
	var found []string
	var first *jsonrpc.Reply
	n := 0
	try := func(name string, params any) {
		r, err := s.c.Call(ctx, name, params)
		if err != nil || r.Error == nil {
			return
		}
		text := r.Text()
		var what []string
		for _, mt := range errmsg.Find(rules, []byte(text), "text/plain") {
			what = append(what, fmt.Sprintf("%s error (%s)", mt.Rule.Platform, strings.TrimSpace(mt.Text)))
		}
		if len(what) == 0 {
			for _, l := range grpcLeaks {
				if m := l.re.FindString(text); m != "" {
					what = append(what, fmt.Sprintf("%s (%s)", l.what, m))
				}
			}
		}
		if len(what) > 0 {
			found = append(found, name+": "+strings.Join(what, ", "))
			if first == nil {
				first = r
			}
		}
	}
	for _, m := range s.methods() {
		if n >= 10 || ctx.Err() != nil {
			break
		}
		if !m.Known || len(m.Params) == 0 || jsonrpc.Classify(m.Name) != jsonrpc.ReadOnly || rpcExcluded(env, m.Name) {
			continue
		}
		n++
		odd := m
		odd.Params = append([]jsonrpc.Param(nil), m.Params...)
		for i := range odd.Params {
			if _, isText := jsonrpcSampleText(odd.Params[i]); isText {
				odd.Params[i].Value = `x'"\`
			}
		}
		try(m.Name, odd.Sample())
	}
	if first == nil {
		return
	}
	ev := first.Exchange.Evidence()
	ev.Data = map[string]string{"found": listOf(found, 8)}
	rpcEmit(env, s, ruleRPCErrorDetails, finding.ConfidenceFirm, ev)
}

// jsonrpcSampleText reports a parameter whose sample is text.
func jsonrpcSampleText(p jsonrpc.Param) (string, bool) {
	m := jsonrpc.Method{ByName: true, Params: []jsonrpc.Param{p}}
	v := m.Sample().(map[string]any)[p.Name]
	s, ok := v.(string)
	return s, ok
}

// rpcCORS sends the preflight a page on another site would, and reports an
// endpoint that lets any site call it from a visitor's browser: a node or
// a tool on the visitor's own machine or network is reachable this way.
func rpcCORS(ctx context.Context, env *engine.Env, s *rpcServer) {
	const origin = "https://yawast-origin.example"
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodOptions, s.c.URL.String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return
	}
	acao := ex.Response.Header.Get("Access-Control-Allow-Origin")
	if acao != origin && acao != "*" {
		return
	}
	ev := ex.Evidence()
	ev.Highlight = "Access-Control-Allow-Origin: " + acao
	ev.Data = map[string]string{"origin": origin, "allow_origin": acao,
		"allow_credentials": ex.Response.Header.Get("Access-Control-Allow-Credentials")}
	rpcEmit(env, s, ruleRPCCORS, finding.ConfidenceCertain, ev)
}

// signInMethod names a method a client guesses at: a sign-in, a code, a
// password.
var signInMethod = regexp.MustCompile(`(?i)login|log_in|signin|sign_in|authenticate|auth\b|token|otp|totp|2fa|mfa|verify|password|passcode|pin\b`)

// rpcBatch: where the server has methods a client guesses at (sign-in,
// codes), a batch of calls (of a method that doesn't exist) answered whole
// means one request can carry as many guesses as it likes, past limits that
// count requests.
func rpcBatch(ctx context.Context, env *engine.Env, s *rpcServer) {
	var guessed []string
	for _, m := range s.methods() {
		if signInMethod.MatchString(jsonrpc.Verb(m.Name)) || signInMethod.MatchString(m.Name) {
			guessed = append(guessed, m.Name)
		}
	}
	if len(guessed) == 0 {
		return
	}
	var batch []json.RawMessage
	for i := 1; i <= rpcBatchSize; i++ {
		batch = append(batch, s.c.Body("yawast.no_such_method", nil, i))
	}
	body, _ := json.Marshal(batch)
	r, err := s.c.Post(ctx, body)
	if err != nil || r.Exchange == nil {
		return
	}
	var replies []json.RawMessage
	if json.Unmarshal(r.Exchange.Body, &replies) != nil || len(replies) < rpcBatchSize {
		return
	}
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{"batch": strconv.Itoa(rpcBatchSize), "answered": strconv.Itoa(len(replies)),
		"methods": listOf(guessed, 8)}
	rpcEmit(env, s, ruleRPCBatch, finding.ConfidenceFirm, ev)
}

// rpcPoints makes the parameters of the methods an OpenRPC document
// describes injection points (captured calls are discovery.render's).
func rpcPoints(env *engine.Env, s *rpcServer) {
	if s.discovery == nil {
		return
	}
	var pts []inject.Point
	source := "jsonrpc@" + s.c.URL.String()
	for _, m := range s.discovery.Methods {
		if rpcExcluded(env, m.Name) || (jsonrpc.Classify(m.Name) == jsonrpc.Destructive && !env.Settings.Destructive) {
			s.skipped = append(s.skipped, m.Name)
			continue
		}
		pts = append(pts, jsonrpc.Points(s.c, m, source, env.Settings.Destructive)...)
	}
	s.points = len(pts)
	facts.AddPoints(env, pts...)
}

func observeRPC(env *engine.Env, s *rpcServer) {
	o := finding.Observation{Kind: "jsonrpc", Subject: s.c.URL.String(), Value: "2.0", Data: map[string]string{}}
	if s.c.V1 {
		o.Value = "1.0"
	}
	if s.product != "" {
		o.Data["product"] = s.product
	}
	ms := s.methods()
	counts := map[jsonrpc.Safety]int{}
	for _, m := range ms {
		counts[jsonrpc.Classify(m.Name)]++
		o.Items = append(o.Items, m.Name)
	}
	sort.Strings(o.Items)
	if s.discovery != nil {
		o.Data["discovery"] = s.discovery.Source
	}
	o.Data["methods"] = strconv.Itoa(len(ms))
	o.Data["read_only"], o.Data["write"], o.Data["destructive"] = strconv.Itoa(counts[jsonrpc.ReadOnly]),
		strconv.Itoa(counts[jsonrpc.Write]), strconv.Itoa(counts[jsonrpc.Destructive])
	if len(s.captured) > 0 {
		o.Data["captured"] = strconv.Itoa(len(s.captured))
	}
	o.Data["points"] = strconv.Itoa(s.points)
	if len(s.skipped) > 0 {
		o.Data["not_called"] = listOf(s.skipped, 10)
	}
	env.Observe(o)
}
