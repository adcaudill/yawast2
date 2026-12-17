package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/errmsg"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// grpcReflection reports a server that answers reflection: anyone can
// download its whole API.
func grpcReflection(ctx context.Context, env *engine.Env, s *grpcServer) {
	if s.reflection == nil || s.reflection.Result == nil || s.reflection.Result.Exchange == nil {
		return
	}
	ev := s.reflection.Result.Exchange.Evidence()
	ev.Data = map[string]string{"service": s.reflection.Service, "services": listOf(s.reflection.Services, 15)}
	if _, err := s.c.Clone(nil, httpx.Anonymous).Reflect(ctx); err == nil {
		ev.Data["without_credentials"] = "yes"
	} else {
		ev.Data["without_credentials"] = "no (it wants the scan's credentials)"
	}
	grpcEmit(env, s, ruleGRPCReflection, finding.ConfidenceCertain, ev)
}

// grpcPlaintext reports native gRPC over cleartext HTTP/2: every call's
// metadata (tokens) and messages cross the network readable.
func grpcPlaintext(env *engine.Env, s *grpcServer) {
	if s.c.Protocol != grpcx.Native || s.c.Base.Scheme != "http" {
		return
	}
	ev := finding.Evidence{Data: map[string]string{"transport": "HTTP/2 cleartext (h2c, prior knowledge)"}}
	if s.reflection != nil && s.reflection.Result != nil && s.reflection.Result.Exchange != nil {
		ev = s.reflection.Result.Exchange.Evidence()
		ev.Data = map[string]string{"transport": "HTTP/2 cleartext (h2c, prior knowledge)"}
	}
	grpcEmit(env, s, ruleGRPCPlaintext, finding.ConfidenceCertain, ev)
}

// grpcAdmin calls the admin services gRPC servers can carry, without
// credentials: channelz (the server's channels, peers, and sockets) and CSDS
// (its xDS configuration: internal clusters and routes); and Health/List,
// whose services go in the observation.
func grpcAdmin(ctx context.Context, env *engine.Env, s *grpcServer) {
	anon := s.c.Clone(nil, httpx.Anonymous)
	var exposed []string
	var first *grpcx.Result
	for _, m := range []struct{ full, what string }{
		{"/grpc.channelz.v1.Channelz/GetTopChannels", "channelz (channels, peers, and call counts)"},
		{"/grpc.channelz.v1.Channelz/GetServers", "channelz (servers and their sockets)"},
		{"/envoy.service.status.v3.ClientStatusDiscoveryService/FetchClientStatus", "CSDS (the xDS configuration)"},
	} {
		r, err := anon.Invoke(ctx, m.full, nil)
		if err != nil || !r.OK() {
			continue
		}
		exposed = append(exposed, m.what)
		if first == nil {
			first = r
		}
	}
	if r, err := anon.Invoke(ctx, "/grpc.health.v1.Health/List", nil); err == nil && r.OK() && len(r.Messages) > 0 {
		s.health = healthServices(r.Messages[0])
	}
	if len(exposed) == 0 {
		return
	}
	ev := first.Exchange.Evidence()
	ev.Data = map[string]string{"services": strings.Join(exposed, "; ")}
	grpcEmit(env, s, ruleGRPCAdminExposed, finding.ConfidenceCertain, ev)
}

// healthServices reads Health/List's reply: a map of service names.
func healthServices(msg []byte) []string {
	var tree map[string]any
	if json.Unmarshal([]byte(grpcx.Blackbox(msg)), &tree) != nil {
		return nil
	}
	var entries []any
	switch v := tree["1"].(type) {
	case []any:
		entries = v
	case map[string]any:
		entries = []any{v}
	}
	var out []string
	for _, e := range entries {
		if m, ok := e.(map[string]any); ok {
			if name, ok := m["1"].(string); ok {
				out = append(out, name)
			}
		}
	}
	return out
}

// ranCodes are statuses that show a method's handler ran: it answered, or
// failed on the request itself, rather than refusing the caller.
var ranCodes = map[int]bool{0: true, 2: true, 3: true, 4: true, 5: true, 6: true, 9: true, 10: true, 11: true, 13: true}

type authProbe struct {
	m   grpcx.Method
	msg []byte
}

// grpcAuth calls the server's methods without any credentials: read-only
// ones with a sample message (server-streaming ones too, with a two-second
// deadline: an interceptor written for unary calls leaves streams open), and
// at the intrusive level writes with an empty message. Destructive methods
// are never called. Some refusing (UNAUTHENTICATED, PERMISSION_DENIED) while
// others answer means the others skip authentication; a made-up token is
// tried on a refusing one.
func grpcAuth(ctx context.Context, env *engine.Env, s *grpcServer) {
	var probes []authProbe
	for _, m := range s.methods() {
		if grpcExcluded(env, m.Full) || m.ClientStream {
			continue
		}
		switch grpcx.Classify(m) {
		case grpcx.ReadOnly:
			probes = append(probes, authProbe{m, sampleMessage(m, s)})
		case grpcx.Write:
			if env.Allows(engine.Intrusive) && !m.ServerStream {
				probes = append(probes, authProbe{m, nil})
			}
		}
	}
	anon := s.c.Clone(nil, httpx.Anonymous)
	var ran, refused []string
	var ranFirst, refusedFirst *grpcx.Result
	var refusedProbe authProbe
	streamRan := false
	for _, p := range probes {
		if ctx.Err() != nil {
			return
		}
		r, err := grpcCall(ctx, anon, p)
		if err != nil || !r.GRPC || !r.Status.Known {
			continue
		}
		code := r.Status.Code
		s.statuses[p.m.Full] = grpcx.CodeName(code)
		switch {
		case code == grpcx.Unauthenticated || code == grpcx.PermissionDeny:
			refused = append(refused, p.m.Full)
			if refusedFirst == nil {
				refusedFirst, refusedProbe = r, p
			}
		case ranCodes[code]:
			label := p.m.Full + " (" + grpcx.CodeName(code) + ")"
			if p.m.ServerStream {
				label += ", a stream"
				streamRan = true
			}
			ran = append(ran, label)
			if ranFirst == nil {
				ranFirst = r
			}
		}
	}
	switch {
	case len(ran) > 0 && len(refused) > 0:
		ev := ranFirst.Exchange.Evidence()
		ev.Data = map[string]string{"answered": listOf(ran, 10), "refused": listOf(refused, 10)}
		if streamRan {
			ev.Data["note"] = "streaming methods answered while unary ones refused: an interceptor that checks only unary calls"
		}
		grpcEmit(env, s, ruleGRPCUnauthenticated, finding.ConfidenceFirm, ev)
	case len(ran) > 0:
		ev := ranFirst.Exchange.Evidence()
		ev.Data = map[string]string{"answered": listOf(ran, 10)}
		grpcEmit(env, s, ruleGRPCUnauthService, finding.ConfidenceFirm, ev)
	}
	if refusedFirst == nil {
		return
	}
	claims, _ := json.Marshal(map[string]any{"sub": "yawast", "exp": time.Now().Add(time.Hour).Unix()})
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
	for _, tok := range []struct{ what, value string }{{"a random token", mcpRandom(24)}, {"an unsigned JWT (alg none)", jwt}} {
		fake := s.c.Clone(http.Header{"Authorization": {"Bearer " + tok.value}}, httpx.Anonymous)
		r, err := grpcCall(ctx, fake, refusedProbe)
		if err != nil || !r.GRPC || !ranCodes[r.Status.Code] {
			continue
		}
		ev := r.Exchange.Evidence()
		ev.Data = map[string]string{"token": tok.what, "method": refusedProbe.m.Full, "status": grpcx.CodeName(r.Status.Code),
			"without_token": grpcx.CodeName(refusedFirst.Status.Code)}
		grpcEmit(env, s, ruleGRPCFakeToken, finding.ConfidenceCertain, ev)
		return
	}
}

// grpcCall makes a probe's call, with a deadline for a server stream.
func grpcCall(ctx context.Context, c *grpcx.Client, p authProbe) (*grpcx.Result, error) {
	if p.m.ServerStream {
		h := c.Header.Clone()
		if h == nil {
			h = http.Header{}
		}
		h.Set("Grpc-Timeout", "2S")
		c = c.Clone(h, c.Context)
	}
	if p.msg == nil {
		return c.Invoke(ctx, p.m.Full)
	}
	return c.Invoke(ctx, p.m.Full, p.msg)
}

// sampleMessage is a method's sample request: from its schema, else the
// app's own captured call, else empty.
func sampleMessage(m grpcx.Method, s *grpcServer) []byte {
	if m.Input != nil {
		b, _ := proto.Marshal(grpcx.Sample(m.Input))
		return b
	}
	if body, ok := s.captured[m.Full]; ok {
		if msg, ok := grpcx.FirstMessage(body); ok {
			return msg
		}
	}
	return []byte{}
}

// grpcLeaks are details gRPC servers put in their error messages: terser
// than an error page, so matched more broadly.
var grpcLeaks = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a stack trace", regexp.MustCompile(`Traceback \(most recent call last\)|\bat [\w.$<>]+\([\w.]+\.(java|kt|scala):\d+\)|goroutine \d+ \[|panic: |\s+at [\w.<>]+ in [^\n]+:line \d+`)},
	{"a source file and line", regexp.MustCompile(`File "[^"]+", line \d+|[\w/.-]+\.(go|py|rb|js|ts|java|cs|php):\d+`)},
	{"a database error", regexp.MustCompile(`(?i)\b(syntax error at or near|unrecognized token|no such (table|column)|SQLSTATE\[?\w*\]?|ORA-\d{5}|duplicate key value|You have an error in your SQL syntax|sqlite3?\.\w+Error|psycopg2?\.\w+|pq: \w+|near "[^"]*": syntax error)`)},
	{"an exception's name", regexp.MustCompile(`\b[A-Z][A-Za-z]+(Exception|Error)(:|\b at\b)|\bjava\.[a-z]+\.\w+Exception|System\.\w+Exception`)},
}

// grpcErrors calls the read-only methods (as the scan) with their sample
// message, and with punctuation in their text fields, and reports error
// details that give away the implementation: stack traces, file paths,
// SQL, exception names, or google.rpc.DebugInfo.
func grpcErrors(ctx context.Context, env *engine.Env, s *grpcServer) {
	rules := errmsg.Default()
	var found []string
	var first *grpcx.Result
	n := 0
	for _, m := range s.methods() {
		if n >= 10 || ctx.Err() != nil {
			break
		}
		if m.Input == nil || m.ClientStream || m.ServerStream || grpcx.Classify(m) != grpcx.ReadOnly || grpcExcluded(env, m.Full) {
			continue
		}
		n++
		odd := grpcx.Sample(m.Input)
		fields := m.Input.Fields()
		for i := 0; i < fields.Len(); i++ {
			if fd := fields.Get(i); fd.Kind() == protoreflect.StringKind && !fd.IsList() {
				odd.Set(fd, protoreflect.ValueOfString(`x'"\`))
			}
		}
		for _, msg := range []proto.Message{grpcx.Sample(m.Input), odd} {
			b, _ := proto.Marshal(msg)
			r, err := s.c.Invoke(ctx, m.Full, b)
			if err != nil || !r.GRPC || r.Status.Code == grpcx.OK {
				continue
			}
			raw := r.Exchange.Raw
			if raw == nil {
				raw = r.Exchange.Body
			}
			text := grpcx.Render(m.Output, raw, r.Exchange.Response)
			var what []string
			if strings.Contains(string(r.Status.Details), "google.rpc.DebugInfo") {
				what = append(what, "google.rpc.DebugInfo in grpc-status-details-bin")
			}
			for _, mt := range errmsg.Find(rules, text, "text/plain") {
				what = append(what, fmt.Sprintf("%s (%s)", mt.Rule.Platform+" error", strings.TrimSpace(mt.Text)))
			}
			if len(what) == 0 {
				for _, l := range grpcLeaks {
					if m := l.re.FindString(r.Status.Message + "\n" + string(r.Status.Details)); m != "" {
						what = append(what, fmt.Sprintf("%s (%s)", l.what, m))
					}
				}
			}
			if len(what) == 0 {
				continue
			}
			found = append(found, m.Full+": "+strings.Join(what, ", "))
			if first == nil {
				first = r
				first.Exchange.Body = text
			}
			break
		}
	}
	if first == nil {
		return
	}
	ev := first.Exchange.Evidence()
	ev.Data = map[string]string{"found": listOf(found, 8), "status": grpcx.CodeName(first.Status.Code)}
	grpcEmit(env, s, ruleGRPCErrorDetails, finding.ConfidenceFirm, ev)
}

// grpcWebCORS sends a gRPC-Web service the preflight a page on another site
// would, and reports one that lets that site call it with the visitor's
// credentials.
func grpcWebCORS(ctx context.Context, env *engine.Env, s *grpcServer) {
	if s.c.Protocol != grpcx.Web {
		return
	}
	target := "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"
	if ms := s.methods(); len(ms) > 0 {
		target = ms[0].Full
	}
	const origin = "https://yawast-origin.example"
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodOptions, s.c.URL(target).String(), nil)
	if err != nil {
		return
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type,x-grpc-web,x-user-agent,authorization")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return
	}
	acao := ex.Response.Header.Get("Access-Control-Allow-Origin")
	creds := strings.EqualFold(ex.Response.Header.Get("Access-Control-Allow-Credentials"), "true")
	if acao != origin && !(acao == "*" && creds) {
		return
	}
	ev := ex.Evidence()
	ev.Highlight = "Access-Control-Allow-Origin: " + acao
	ev.Data = map[string]string{"origin": origin, "allow_origin": acao, "allow_credentials": strconv.FormatBool(creds),
		"allow_headers": ex.Response.Header.Get("Access-Control-Allow-Headers")}
	grpcEmit(env, s, ruleGRPCWebCORS, finding.ConfidenceCertain, ev)
}
