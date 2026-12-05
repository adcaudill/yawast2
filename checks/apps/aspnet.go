package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ASPNet{}) }

const (
	ruleASPNetDebug    = "app.aspnet.debug"
	ruleASPNetHandlers = "app.aspnet.handlers"
)

// handlerExts are ASP.NET handler extensions; .rem and .soap are .NET
// Remoting.
var handlerExts = []string{"aspx", "ashx", "asmx", "soap", "rem"}

// handlerErrors appear in ASP.NET's responses for missing resources handled
// by ASP.NET (rather than IIS's static 404).
var handlerErrors = []string{"RemotingException", "System.Web.HttpException", "HttpException",
	"FileNotFoundException", "Server Error in '/"}

// ASPNet checks ASP.NET applications for debugging enabled (the DEBUG verb)
// and for handler mappings that answer for any name (including .NET
// Remoting). It runs only when collected pages show ASP.NET.
type ASPNet struct{}

func (ASPNet) Meta() engine.Meta {
	return engine.Meta{
		ID:            "apps.aspnet",
		Name:          "ASP.NET configuration",
		Description:   "On ASP.NET sites, checks whether debugging is enabled (DEBUG verb) and which handlers are mapped.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "aspnet")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "aspnet"},
		Rules:         []string{ruleASPNetDebug, ruleASPNetHandlers},
	}
}

// aspnetPage returns a page that shows ASP.NET, preferring an .aspx page
// (debugging is per application, and DEBUG must reach ASP.NET).
func aspnetPage(env *engine.Env) *httpx.Exchange {
	var first *httpx.Exchange
	for _, ex := range pages(env) {
		h := ex.Response.Header
		signs := h.Get("X-AspNet-Version") != "" || h.Get("X-AspNetMvc-Version") != "" ||
			strings.Contains(h.Get("X-Powered-By"), "ASP.NET") ||
			strings.Contains(strings.Join(h.Values("Set-Cookie"), ";"), "ASP.NET_SessionId") ||
			strings.Contains(string(ex.Body), "__VIEWSTATE")
		aspx := strings.HasSuffix(strings.ToLower(ex.Request.URL.Path), ".aspx")
		if (signs || aspx) && ex.Response.StatusCode < 400 {
			if aspx {
				return ex
			}
			if first == nil {
				first = ex
			}
		}
	}
	return first
}

func (ASPNet) Run(ctx context.Context, env *engine.Env) error {
	page := aspnetPage(env)
	if page == nil {
		return nil
	}

	// DEBUG with "Command: stop-debug" returns "OK" when debugging is
	// enabled. Servers that answer any verb alike are ruled out with an
	// unknown verb.
	verb := func(method string) (*httpx.Exchange, error) {
		req, err := http.NewRequestWithContext(ctx, method, page.Request.URL.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Command", "stop-debug")
		req.Header.Set("Accept", "*/*")
		return env.HTTP.Do(req)
	}
	if ex, err := verb("DEBUG"); err == nil && ex.Response.StatusCode == http.StatusOK && strings.TrimSpace(string(ex.Body)) == "OK" {
		if ctrl, err := verb("X" + strings.ToUpper(inject.Letters(6))); err == nil &&
			(ctrl.Response.StatusCode != http.StatusOK || strings.TrimSpace(string(ctrl.Body)) != "OK") {
			emit(env, ruleASPNetDebug, ex, finding.ConfidenceCertain, "OK", nil)
		}
	}

	// Handlers: a random name per extension; ASP.NET answers with its own
	// errors (or redirects to a custom error page with aspxerrorpath).
	base := *page.Request.URL
	base.RawQuery, base.Fragment = "", ""
	var mapped []string
	var evidence *httpx.Exchange
	for _, ext := range handlerExts {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := base.ResolveReference(&url.URL{Path: inject.Token(12) + "." + ext})
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			continue
		}
		hit := strings.Contains(ex.Response.Header.Get("Location"), "aspxerrorpath")
		if !hit && ex.Response.StatusCode >= 400 {
			for _, marker := range handlerErrors {
				if strings.Contains(string(ex.Body), marker) {
					hit = true
					break
				}
			}
		}
		if hit {
			mapped = append(mapped, ext)
			if evidence == nil || ext == "rem" || ext == "soap" {
				evidence = ex
			}
		}
	}
	if len(mapped) > 0 {
		emit(env, ruleASPNetHandlers, evidence, finding.ConfidenceFirm, "",
			map[string]string{"handlers": strings.Join(mapped, ", ")})
	}
	return nil
}
