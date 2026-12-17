package web

import (
	"context"
	"errors"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GRPC{}) }

const (
	ruleGRPCReflection      = "http.grpc.reflection"
	ruleGRPCPlaintext       = "http.grpc.plaintext"
	ruleGRPCAdminExposed    = "http.grpc.admin-exposed"
	ruleGRPCUnauthenticated = "http.grpc.unauthenticated"
	ruleGRPCUnauthService   = "http.grpc.unauthenticated-service"
	ruleGRPCFakeToken       = "http.grpc.fake-token-accepted" //nolint:gosec // a rule ID, not a credential
	ruleGRPCErrorDetails    = "http.grpc.error-details"
	ruleGRPCWebCORS         = "http.grpc.web-cors"
	maxGRPCServers          = 8
	maxGRPCMethods          = 60
)

// grpcInternal are services every gRPC server may carry, tested apart and
// never made injection points.
var grpcInternal = regexp.MustCompile(`^(grpc\.(reflection|health|channelz|lb|testing)\.|envoy\.service\.status\.|xds\.)`)

// grpcMethodPath is a gRPC method in a script: "/package.Service/Method".
var grpcMethodPath = regexp.MustCompile(`["'\x60]/([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*\.[A-Z][A-Za-z0-9_]*)/([A-Z][A-Za-z0-9_]*)["'\x60]`)

// GRPC finds gRPC services (at --grpc, the target, and the gRPC-Web services
// the site's pages call), native or gRPC-Web, and tests each: reflection,
// cleartext transport, admin services, which methods answer without
// credentials or with a made-up token, error details, and gRPC-Web's CORS.
// Its methods' string fields become injection points, from reflection,
// --grpc-proto, or the app's own captured calls (without a schema).
type GRPC struct{}

func (GRPC) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.grpc",
		Name: "gRPC services",
		Description: "Finds gRPC services (native over HTTP/2, cleartext or TLS, and gRPC-Web) at --grpc, the target, and those " +
			"the site's pages call, and tests each: server reflection, cleartext transport, admin services (channelz, " +
			"CSDS), methods that answer without credentials (streaming ones too) or with a made-up token, error details, " +
			"gRPC-Web CORS, methods exposed as JSON by a transcoding gateway (and around authentication), and, when " +
			"intrusive, raised message-size limits and decompression without one; makes the string fields of its methods (from reflection, --grpc-proto, or the app's own " +
			"calls, without a schema) injection points.",
		Phase:         engine.PhaseAnalysis, // before the injection checks, which test its points
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "grpc"},
		After:         []string{"discovery.render"},
		Escalates: []engine.Escalation{{Level: engine.Intrusive,
			Adds: "write methods probed for authentication (an empty message), and their fields tested by the injection checks; " +
				"a message just over gRPC's 4 MiB limit, and 8 MiB compressed to about 16 KiB, to test the server's limits"}},
		Rules: []string{ruleGRPCReflection, ruleGRPCPlaintext, ruleGRPCAdminExposed, ruleGRPCUnauthenticated, ruleGRPCUnauthService,
			ruleGRPCFakeToken, ruleGRPCErrorDetails, ruleGRPCWebCORS, ruleGRPCGatewayExposed, ruleGRPCGatewayAuthSkip,
			ruleGRPCMessageSize, ruleGRPCDecompression},
		Observes: []string{"grpc"},
	}
}

// grpcServer is a server found, and what's known of it.
type grpcServer struct {
	c          *grpcx.Client
	schema     *grpcx.Schema
	source     string // where the schema came from
	reflection *grpcx.Reflection
	scripted   []string          // methods named in the site's scripts
	captured   map[string][]byte // the app's own calls: method -> request body
	health     []string          // services Health/List named
	points     int
	skipped    []string
	statuses   map[string]string // method -> how it answered without credentials
}

func (GRPC) Run(ctx context.Context, env *engine.Env) error {
	servers := grpcServers(ctx, env)
	for _, s := range servers {
		if err := ctx.Err(); err != nil {
			return err
		}
		testGRPCServer(ctx, env, s)
		observeGRPC(env, s)
	}
	grpcGateway(ctx, env, servers)
	return nil
}

type grpcCandidate struct {
	u        *url.URL
	captured map[string][]byte
	scripted []string
}

// grpcServers finds the servers to test: --grpc's (host:port tried over TLS,
// then cleartext), the target, and the gRPC-Web services the site's pages
// called (in the browser) or name in their scripts.
func grpcServers(ctx context.Context, env *engine.Env) []*grpcServer {
	cands := map[string]*grpcCandidate{}
	var order []string
	add := func(u *url.URL) *grpcCandidate {
		b := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimSuffix(u.Path, "/")}
		k := b.String()
		if c := cands[k]; c != nil {
			return c
		}
		c := &grpcCandidate{u: b, captured: map[string][]byte{}}
		cands[k] = c
		order = append(order, k)
		return c
	}
	for _, spec := range env.Settings.GRPCServers {
		spec = strings.TrimSpace(spec)
		if !strings.Contains(spec, "://") {
			for _, scheme := range []string{"https", "http"} {
				if u, err := url.Parse(scheme + "://" + spec); err == nil {
					add(u)
				}
			}
			continue
		}
		if u, err := url.Parse(spec); err == nil {
			add(u)
		}
	}
	add(&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host})
	reqs, _ := engine.Get(env.KB, facts.APIRequests)
	for _, r := range reqs {
		ct := strings.ToLower(r.ContentType)
		u, err := url.Parse(r.URL)
		if err != nil || !strings.HasPrefix(ct, "application/grpc") {
			continue
		}
		i := strings.LastIndex(u.Path, "/")
		j := strings.LastIndex(u.Path[:max(i, 0)], "/")
		if i <= 0 || j < 0 {
			continue
		}
		base := *u
		base.Path, base.RawQuery = u.Path[:j], ""
		c := add(&base)
		if _, ok := c.captured[u.Path[j:]]; !ok {
			c.captured[u.Path[j:]] = []byte(r.Body)
		}
	}
	origin := add(&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host})
	for _, ex := range pages(env) {
		if ct := strings.ToLower(ex.Response.Header.Get("Content-Type")); !strings.Contains(ct, "javascript") && !strings.Contains(ct, "html") {
			continue
		}
		for _, m := range grpcMethodPath.FindAllStringSubmatch(string(ex.Body), 200) {
			origin.scripted = append(origin.scripted, "/"+m[1]+"/"+m[2])
		}
	}
	var out []*grpcServer
	seen := map[string]bool{}
	for _, k := range order {
		if len(out) >= maxGRPCServers || ctx.Err() != nil {
			break
		}
		cand := cands[k]
		c, _, err := grpcx.Probe(ctx, env.HTTP, cand.u)
		if err != nil {
			continue
		}
		key := string(c.Protocol) + " " + c.Base.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		s := &grpcServer{c: c, captured: cand.captured, statuses: map[string]string{}}
		sort.Strings(cand.scripted)
		s.scripted = slicesCompact(cand.scripted)
		out = append(out, s)
	}
	return out
}

func slicesCompact(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func testGRPCServer(ctx context.Context, env *engine.Env, s *grpcServer) {
	if ref, err := s.c.Reflect(ctx); err == nil {
		s.reflection = ref
		if sc, err := grpcx.FromFiles(ref.Files); err == nil {
			s.schema, s.source = sc, "reflection"
		}
	} else if !errors.Is(err, grpcx.ErrNoReflection) && ctx.Err() != nil {
		return
	}
	if s.schema == nil && len(env.Settings.GRPCFiles) > 0 {
		if sc, err := grpcx.FromFiles(env.Settings.GRPCFiles); err == nil {
			s.schema, s.source = sc, "--grpc-proto"
		}
	}
	grpcReflection(ctx, env, s)
	grpcPlaintext(env, s)
	grpcAdmin(ctx, env, s)
	grpcAuth(ctx, env, s)
	grpcErrors(ctx, env, s)
	grpcWebCORS(ctx, env, s)
	grpcLimits(ctx, env, s)
	grpcPoints(env, s)
}

// grpcExcluded reports a method --grpc-exclude-methods names, by its name,
// Service/Method, or package.Service/Method.
func grpcExcluded(env *engine.Env, full string) bool {
	full = strings.TrimPrefix(full, "/")
	svc, name, _ := strings.Cut(full, "/")
	short := svc[strings.LastIndex(svc, ".")+1:] + "/" + name
	for _, g := range env.Settings.GRPCExcludeMethods {
		for _, s := range []string{name, short, full} {
			if ok, _ := path.Match(g, s); ok || g == s {
				return true
			}
		}
	}
	return false
}

// methods are the server's own methods (not reflection, health, or admin):
// from its schema, or named in the site's scripts or captured calls.
func (s *grpcServer) methods() []grpcx.Method {
	var out []grpcx.Method
	have := map[string]bool{}
	if s.schema != nil {
		for _, m := range s.schema.Methods {
			if !grpcInternal.MatchString(m.Service) {
				out = append(out, m)
				have[m.Full] = true
			}
		}
	}
	extra := append([]string(nil), s.scripted...)
	for m := range s.captured {
		extra = append(extra, m)
	}
	sort.Strings(extra)
	for _, full := range extra {
		svc, name, _ := strings.Cut(strings.TrimPrefix(full, "/"), "/")
		if have[full] || grpcInternal.MatchString(svc) || name == "" {
			continue
		}
		have[full] = true
		out = append(out, grpcx.Method{Service: svc, Name: name, Full: full})
	}
	if len(out) > maxGRPCMethods {
		out = out[:maxGRPCMethods]
	}
	return out
}

// grpcPoints makes the methods' string fields injection points: with a
// schema, every unary method's (read-only at every level, writes when
// intrusive, destructive never); without one, the app's own captured calls'.
func grpcPoints(env *engine.Env, s *grpcServer) {
	source := "grpc@" + s.c.Base.String()
	var pts []inject.Point
	done := map[string]bool{}
	for _, m := range s.methods() {
		if grpcExcluded(env, m.Full) || (grpcx.Classify(m) == grpcx.Destructive && !env.Settings.Destructive) {
			s.skipped = append(s.skipped, m.Full)
			continue
		}
		if m.Input != nil {
			pts = append(pts, grpcx.Points(s.c, m, source, env.Settings.Destructive)...)
			done[m.Full] = true
		}
	}
	captured := make([]string, 0, len(s.captured))
	for m := range s.captured {
		captured = append(captured, m)
	}
	sort.Strings(captured)
	for _, m := range captured {
		if !done[m] && !grpcExcluded(env, m) {
			pts = append(pts, grpcx.BlackboxPoints(s.c, m, s.captured[m], source, env.Settings.Destructive)...)
		}
	}
	s.points = len(pts)
	facts.AddPoints(env, pts...)
}

func observeGRPC(env *engine.Env, s *grpcServer) {
	o := finding.Observation{Kind: "grpc", Subject: s.c.Base.String(), Value: string(s.c.Protocol), Data: map[string]string{}}
	if s.c.Protocol == grpcx.Native {
		o.Data["transport"] = "TLS"
		if s.c.Base.Scheme == "http" {
			o.Data["transport"] = "cleartext (h2c)"
		}
	}
	o.Data["reflection"] = "off"
	if s.reflection != nil {
		o.Data["reflection"] = strings.TrimSuffix(strings.TrimPrefix(s.reflection.Service, "grpc.reflection."), ".ServerReflection")
		o.Items = s.reflection.Services
	}
	if s.source != "" {
		o.Data["schema"] = s.source
	}
	counts := map[grpcx.Safety]int{}
	streaming := 0
	ms := s.methods()
	for _, m := range ms {
		counts[grpcx.Classify(m)]++
		if m.ClientStream || m.ServerStream {
			streaming++
		}
	}
	o.Data["methods"] = strconv.Itoa(len(ms))
	o.Data["read_only"], o.Data["write"], o.Data["destructive"] = strconv.Itoa(counts[grpcx.ReadOnly]),
		strconv.Itoa(counts[grpcx.Write]), strconv.Itoa(counts[grpcx.Destructive])
	if streaming > 0 {
		o.Data["streaming"] = strconv.Itoa(streaming)
	}
	if len(s.captured) > 0 {
		o.Data["captured"] = strconv.Itoa(len(s.captured))
	}
	if len(s.health) > 0 {
		o.Data["health_services"] = strings.Join(s.health, ", ")
	}
	o.Data["points"] = strconv.Itoa(s.points)
	if len(s.skipped) > 0 {
		o.Data["not_called"] = listOf(s.skipped, 10)
	}
	env.Observe(o)
}

func grpcEmit(env *engine.Env, s *grpcServer, rule string, conf finding.Confidence, ev finding.Evidence) {
	env.Emit(finding.Finding{RuleID: rule, Confidence: conf, Location: finding.Location{URL: s.c.Base.String(), Method: "POST"},
		Evidence: ev})
}
