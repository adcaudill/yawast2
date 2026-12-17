package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/mcpx"
	"github.com/adcaudill/yawast2/internal/tokens"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func mcpRandom(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mcpAs connects as someone else (header, wrap) and lists the tools.
func mcpAs(ctx context.Context, env *engine.Env, s *mcpServer, header http.Header, wrap func(context.Context) context.Context,
	transports []mcpx.Transport) ([]mcpx.Tool, *mcpx.Reply, error) {
	c, err := mcpx.Connect(ctx, env.HTTP, s.where(), mcpx.Options{Header: header, Context: wrap, Transports: transports})
	if err != nil {
		return nil, nil, err
	}
	defer c.Close(ctx)
	return c.Tools(ctx)
}

// mcpFakeToken: where the server refuses a request without credentials, a
// made-up bearer token (random, and an unsigned JWT) is tried. A server
// that answers either doesn't check its tokens.
func mcpFakeToken(ctx context.Context, env *engine.Env, s *mcpServer, transports []mcpx.Transport) {
	claims, _ := json.Marshal(map[string]any{"sub": "yawast", "aud": s.where().String(), "exp": time.Now().Add(time.Hour).Unix(),
		"scope": "mcp"})
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(claims) + "."
	for _, tok := range []struct{ what, value string }{{"a random token", mcpRandom(24)}, {"an unsigned JWT (alg none)", jwt}} {
		tools, r, err := mcpAs(ctx, env, s, http.Header{"Authorization": {"Bearer " + tok.value}}, httpx.Anonymous, transports)
		if err != nil || r == nil || r.Exchange == nil {
			continue
		}
		ev := r.Exchange.Evidence()
		ev.Data = map[string]string{"token": tok.what, "tools": strconv.Itoa(len(tools))}
		mcpEmit(env, s, ruleMCPFakeToken, finding.ConfidenceCertain, ev)
		return
	}
}

// mcpSessionAsAuth: the scan's session ID, sent without its credentials. A
// server that answers takes the session for authentication, so whoever
// learns an ID has the session (the specification forbids it).
func mcpSessionAsAuth(ctx context.Context, env *engine.Env, s *mcpServer, c *mcpx.Client) {
	if c.SessionID == "" {
		return
	}
	bare := c.Clone(nil, httpx.Anonymous)
	bare.SessionID = c.SessionID
	tools, r, err := bare.Tools(ctx)
	if err != nil || r == nil || r.Exchange == nil || len(tools) == 0 {
		return
	}
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{"tools": strconv.Itoa(len(tools))}
	mcpEmit(env, s, ruleMCPSessionAsAuth, finding.ConfidenceCertain, ev)
}

// mcpOrigin sends the server a request as a page on another site would,
// with its Origin. The specification says servers must refuse it (403):
// otherwise a page can reach a server on the visitor's machine or network
// by DNS rebinding.
func mcpOrigin(ctx context.Context, env *engine.Env, s *mcpServer) {
	const origin = "https://yawast-origin.example"
	h := s.c.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("Origin", origin)
	oc := s.c.Clone(h, s.c.Context)
	if err := oc.Start(ctx); err != nil {
		return
	}
	defer oc.Close(ctx)
	tools, r, err := oc.Tools(ctx)
	if err != nil || r == nil || r.Exchange == nil {
		return
	}
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{"origin": origin, "tools": strconv.Itoa(len(tools))}
	if acao := r.Exchange.Response.Header.Get("Access-Control-Allow-Origin"); acao == origin || acao == "*" {
		ev.Data["cors"] = "Access-Control-Allow-Origin: " + acao + " also lets that site read the answers"
	}
	mcpEmit(env, s, ruleMCPOrigin, finding.ConfidenceCertain, ev)
}

// mcpHeaderMismatch: in the stateless revision a request's Mcp-Method and
// Mcp-Name headers must match its body, or it's refused (400), since
// gateways route and authorize by the headers. Each mismatch names a tool
// that doesn't exist, so nothing runs whatever the server does.
func mcpHeaderMismatch(ctx context.Context, env *engine.Env, s *mcpServer) {
	tool := "yawast-none-" + mcpRandom(4)
	var missed []string
	var first *mcpx.Reply
	try := func(what string, header map[string]string, params map[string]any) {
		req, id, err := s.c.NewRequest(ctx, "tools/call", params)
		if err != nil {
			return
		}
		for k, v := range header {
			if v == "" {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, v)
			}
		}
		r, err := s.c.Send(req, id)
		if r == nil || r.Exchange == nil || r.Exchange.Response.StatusCode == http.StatusBadRequest {
			return // refused: the headers are checked
		}
		var ae *mcpx.AuthError
		if errors.As(err, &ae) || (err != nil && r.Error == nil && r.Result == nil) {
			return
		}
		if r.Error != nil && r.Error.Code == -32020 {
			return
		}
		did := "ran the body's tools/call"
		if strings.Contains(string(r.Result), `"tools"`) {
			did = "followed the header (tools/list)"
		}
		missed = append(missed, what+": "+did)
		if first == nil {
			first = r
		}
	}
	try("Mcp-Method tools/list, body tools/call", map[string]string{"Mcp-Method": "tools/list", "Mcp-Name": ""},
		map[string]any{"name": tool, "arguments": map[string]any{}})
	try("Mcp-Name another tool than the body's", map[string]string{"Mcp-Name": tool + "-other"},
		map[string]any{"name": tool, "arguments": map[string]any{}})
	if len(missed) == 0 {
		return
	}
	ev := first.Exchange.Evidence()
	ev.Data = map[string]string{"accepted": strings.Join(missed, "; ")}
	mcpEmit(env, s, ruleMCPHeaderMismatch, finding.ConfidenceCertain, ev)
}

// mcpSessionCount is how many sessions are opened to study their IDs.
const mcpSessionCount = 16

var uuidV1 = regexp.MustCompile(`(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?1[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}$`)

// mcpSessions opens sessions of its own (never the scan's) to study their
// IDs (repeated, a counter, the time, a hash of either, time-based UUIDs,
// or under 64 bits), and ends one (DELETE) to see whether its ID still
// works: the specification says a server must answer it with 404.
func mcpSessions(ctx context.Context, env *engine.Env, s *mcpServer, c *mcpx.Client) {
	var ids []string
	var at []time.Time
	var hello *httpx.Exchange
	for range mcpSessionCount {
		if ctx.Err() != nil {
			return
		}
		cl := c.Clone(c.Header, c.Context)
		if cl.Start(ctx) != nil || cl.SessionID == "" {
			break
		}
		ids, at = append(ids, cl.SessionID), append(at, time.Now())
		if hello == nil {
			hello = cl.Hello
		}
		cl.Close(ctx)
	}
	if len(ids) >= 8 && hello != nil {
		kind, detail := "", ""
		uniq := map[string]bool{}
		v1 := 0
		for _, id := range ids {
			uniq[id] = true
			if uuidV1.MatchString(id) {
				v1++
			}
		}
		switch p := tokens.Analyze(ids, at); {
		case len(uniq) < len(ids):
			kind, detail = "repeated", strconv.Itoa(len(ids)-len(uniq))+" of "+strconv.Itoa(len(ids))+" new sessions were given an ID already issued"
		case v1 == len(ids):
			kind, detail = "time-based UUID", "every ID is a version 1 UUID, made of the time and the server's MAC address"
		case p.Kind != "" && p.Kind != "under-128":
			kind, detail = p.Kind, p.Detail
		}
		if kind != "" {
			ev := hello.Evidence()
			ev.Data = map[string]string{"pattern": kind, "shown": detail, "ids": listOf(ids, 5)}
			mcpEmit(env, s, ruleMCPSessionPredictable, finding.ConfidenceFirm, ev)
		}
	}
	cl := c.Clone(c.Header, c.Context)
	if cl.Start(ctx) != nil || cl.SessionID == "" {
		return
	}
	ex, err := cl.Delete(ctx)
	if err != nil || ex.Response.StatusCode >= 300 {
		return // ending sessions isn't supported (405), which the specification allows
	}
	tools, r, err := cl.Tools(ctx)
	if err != nil || r == nil || r.Exchange == nil {
		return
	}
	ev := r.Exchange.Evidence()
	ev.Data = map[string]string{"delete_status": strconv.Itoa(ex.Response.StatusCode), "tools": strconv.Itoa(len(tools))}
	mcpEmit(env, s, ruleMCPSessionNotTerminated, finding.ConfidenceCertain, ev)
}

// prm is RFC 9728 protected resource metadata.
type prm struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
	from                 *httpx.Exchange
}

var resourceMetadata = regexp.MustCompile(`resource_metadata="?([^",\s]+)`)

// fetchPRM finds a server's protected resource metadata: at the URL its
// challenge names, else at the well-known URI with the server's path
// inserted, else at the root.
func fetchPRM(ctx context.Context, env *engine.Env, u *url.URL, challenge string) *prm {
	var urls []string
	if m := resourceMetadata.FindStringSubmatch(challenge); m != nil {
		if ref, err := u.Parse(m[1]); err == nil {
			urls = append(urls, ref.String())
		}
	}
	root := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource"
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		urls = append(urls, root+p)
	}
	urls = append(urls, root)
	for _, v := range urls {
		ex, err := env.HTTP.Get(httpx.Anonymous(ctx), v)
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		var m prm
		if json.Unmarshal(ex.Body, &m) == nil && m.Resource != "" {
			m.from = ex
			return &m
		}
	}
	return nil
}

// mcpAuthMetadata checks what a server that wants credentials tells a client
// about getting them: the WWW-Authenticate challenge, the protected resource
// metadata (RFC 9728) it points to, and its authorization server's metadata
// (RFC 8414). A client can't find out how to sign in without them, and some
// of what they say weakens the sign-in.
func mcpAuthMetadata(ctx context.Context, env *engine.Env, s *mcpServer, ref *httpx.Exchange) {
	challenge := ref.Response.Header.Get("WWW-Authenticate")
	m := fetchPRM(ctx, env, s.where(), challenge)
	if m == nil {
		if ref.Response.StatusCode != http.StatusUnauthorized {
			return
		}
		ev := ref.Evidence()
		ev.Data = map[string]string{"www_authenticate": challenge}
		if challenge == "" {
			ev.Data["www_authenticate"] = "(none)"
		}
		mcpEmit(env, s, ruleMCPAuthMetadataMissing, finding.ConfidenceFirm, ev)
		return
	}
	var problems []string
	if challenge == "" && ref.Response.StatusCode == http.StatusUnauthorized {
		problems = append(problems, "the 401 has no WWW-Authenticate challenge")
	} else if !resourceMetadata.MatchString(challenge) && ref.Response.StatusCode == http.StatusUnauthorized {
		problems = append(problems, "the challenge doesn't name the metadata (resource_metadata)")
	}
	want := strings.TrimSuffix((&url.URL{Scheme: s.where().Scheme, Host: s.where().Host, Path: s.where().Path}).String(), "/")
	if strings.TrimSuffix(m.Resource, "/") != want {
		problems = append(problems, "the metadata's resource is "+m.Resource+", not the server's URL ("+want+"): clients ask for tokens for the wrong audience")
	}
	if len(m.AuthorizationServers) == 0 {
		problems = append(problems, "the metadata names no authorization server")
	}
	for _, sc := range m.ScopesSupported {
		switch strings.ToLower(sc) {
		case "*", "all", "full", "full-access", "admin":
			problems = append(problems, "a scope that grants everything ("+sc+")")
		}
	}
	for i, as := range m.AuthorizationServers {
		au, err := url.Parse(as)
		if err != nil {
			problems = append(problems, "the authorization server "+as+" isn't a URL")
			continue
		}
		if au.Scheme != "https" && !loopback(au.Hostname()) {
			problems = append(problems, "the authorization server "+as+" isn't HTTPS")
		}
		if i == 0 {
			problems = append(problems, asProblems(ctx, env, au)...)
		}
	}
	if len(problems) == 0 {
		return
	}
	ev := m.from.Evidence()
	ev.Data = map[string]string{"problems": strings.Join(problems, "; "), "www_authenticate": challenge}
	mcpEmit(env, s, ruleMCPAuthMetadataInvalid, finding.ConfidenceFirm, ev)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// asProblems reads an authorization server's metadata (RFC 8414's well-known
// URI with the issuer's path inserted, then OpenID Connect's, inserted and
// appended) and checks its issuer and PKCE support, which an MCP client
// needs: it must refuse to sign in without S256.
func asProblems(ctx context.Context, env *engine.Env, issuer *url.URL) []string {
	p := strings.TrimSuffix(issuer.Path, "/")
	origin := issuer.Scheme + "://" + issuer.Host
	for _, v := range []string{origin + "/.well-known/oauth-authorization-server" + p, origin + "/.well-known/openid-configuration" + p,
		origin + p + "/.well-known/openid-configuration"} {
		ex, err := env.HTTP.Get(httpx.Anonymous(ctx), v)
		if errors.Is(err, httpx.ErrOutOfScope) {
			return nil // another host: not the scan's to check
		}
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		var md struct {
			Issuer  string   `json:"issuer"`
			Methods []string `json:"code_challenge_methods_supported"`
		}
		if json.Unmarshal(ex.Body, &md) != nil || md.Issuer == "" {
			continue
		}
		var out []string
		if strings.TrimSuffix(md.Issuer, "/") != strings.TrimSuffix(issuer.String(), "/") {
			out = append(out, "the authorization server's metadata names another issuer ("+md.Issuer+")")
		}
		s256 := false
		for _, m := range md.Methods {
			s256 = s256 || m == "S256"
		}
		if !s256 {
			out = append(out, "the authorization server doesn't list PKCE with S256 (code_challenge_methods_supported), so MCP clients must refuse to sign in")
		}
		return out
	}
	return []string{"no metadata at the authorization server " + issuer.String() + " (RFC 8414 or OpenID Connect discovery)"}
}
