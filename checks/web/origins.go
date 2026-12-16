package web

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Origins{}) }

// Origins records the HTTPS hosts the application uses, from what the scan
// saw: the pages it fetched, the scripts, the forms' actions, the requests
// the pages made in the browser, and the absolute URLs pages load or link
// (src, href, action). Each is marked first party (the target's own
// registrable domain) or third party. --tls-hosts all runs the TLS checks
// against the first-party hosts.
type Origins struct{}

func (Origins) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.origins",
		Name: "HTTPS hosts the application uses",
		Description: "Lists the HTTPS hosts the pages, scripts, forms, and browser requests use, first and third party " +
			"(an observation; --tls-hosts all checks the first-party hosts' TLS).",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"http"},
		Observes:      []string{"http.origins"},
	}
}

// absoluteURL finds the absolute https URLs a page loads or links.
var absoluteURL = regexp.MustCompile(`(?i)(?:src|href|action)\s*=\s*["']?(https://[^"'\s>]+)`)

func (Origins) Run(_ context.Context, env *engine.Env) error {
	if env.Target.Scheme != "https" && env.Target.Scheme != "http" {
		return nil
	}
	hosts := map[string]bool{}
	add := func(u *url.URL) {
		if u == nil || u.Scheme != "https" || u.Hostname() == "" {
			return
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		hosts[net.JoinHostPort(strings.ToLower(u.Hostname()), port)] = true
	}
	addRaw := func(raw string) {
		if u, err := url.Parse(raw); err == nil {
			add(u)
		}
	}
	add(env.Target)
	pages := engine.Slice(env.KB, facts.Pages)
	pages = append(pages, engine.Slice(env.KB, facts.Scripts)...)
	if root, ok := engine.Get(env.KB, facts.Root); ok && root != nil {
		pages = append(pages, root)
	}
	for _, ex := range pages {
		if ex == nil || ex.Request == nil {
			continue
		}
		add(ex.Request.URL)
		if ex.Response != nil && ex.Response.Request != nil {
			add(ex.Response.Request.URL) // after redirects
		}
		for _, m := range absoluteURL.FindAllSubmatch(ex.Body, -1) {
			addRaw(string(m[1]))
		}
	}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		add(f.Form.Action)
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		addRaw(r.URL)
	}
	if len(hosts) == 0 {
		return nil
	}
	org := mailx.OrgDomain(env.Target.Hostname())
	data := map[string]string{}
	var items []string
	first := 0
	for h := range hosts {
		host, _, _ := net.SplitHostPort(h)
		kind := "third party"
		if org != "" && mailx.OrgDomain(host) == org {
			kind = "first party"
			first++
		}
		data[h] = kind
		items = append(items, h+" ("+kind+")")
	}
	sort.Strings(items)
	value := plural(len(hosts), "HTTPS host") + ", " + plural(first, "first-party host")
	env.Observe(finding.Observation{Kind: "http.origins", Subject: env.Target.Host, Value: value, Items: items, Data: data})
	return nil
}

func plural(n int, what string) string {
	s := what + "s"
	if n == 1 {
		s = what
	}
	return strconv.Itoa(n) + " " + s
}
