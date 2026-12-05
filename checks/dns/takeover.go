package dnscheck

import (
	"context"
	_ "embed"
	"net/http"
	"regexp"
	"strings"

	"github.com/miekg/dns"
	"go.yaml.in/yaml/v3"
	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Takeover{}) }

const ruleTakeover = "dns.takeover"

//go:embed takeover.yaml
var takeoverYAML []byte

type takeoverService struct {
	Service     string   `yaml:"service"`
	CNAME       []string `yaml:"cname"`
	Fingerprint string   `yaml:"fingerprint"`
	NXDomain    bool     `yaml:"nxdomain"`
	Edge        bool     `yaml:"edge"`
	re          *regexp.Regexp
}

var takeoverServices = func() []takeoverService {
	var doc struct {
		Services []takeoverService `yaml:"services"`
	}
	if err := yaml.Unmarshal(takeoverYAML, &doc); err != nil {
		panic(err)
	}
	for i := range doc.Services {
		if doc.Services[i].Fingerprint != "" {
			doc.Services[i].re = regexp.MustCompile(doc.Services[i].Fingerprint)
		}
	}
	return doc.Services
}()

// maxCNAMEHops bounds the CNAME chain followed.
const maxCNAMEHops = 5

// takeoverFetch requests a host's home page; tests replace it.
var takeoverFetch = func(ctx context.Context, env *engine.Env, host string) (*httpx.Exchange, error) {
	var last error
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/", nil)
		if err != nil {
			return nil, err
		}
		ex, err := env.HTTP.Do(req)
		if err == nil {
			return ex, nil
		}
		last = err
	}
	return nil, last
}

// Takeover looks for host names that can be taken over: a CNAME to a
// service's resource that no longer exists (the target does not resolve,
// or the service answers with its "no such site" page), which anyone can
// then create in their own account and serve content under the name; or a
// CNAME into a domain that is not registered, which anyone can register.
// It checks the target's host name and the subdomains dns.subdomains found.
type Takeover struct{}

func (Takeover) Meta() engine.Meta {
	return engine.Meta{
		ID:   "dns.takeover",
		Name: "Subdomain takeover",
		Description: "Follows the CNAMEs of the host name (and subdomains found by dns.subdomains) and reports " +
			"those pointing at deleted cloud resources or unregistered domains.",
		Phase:         engine.PhaseDiscovery, // after dns.subdomains
		Intrusiveness: engine.Passive,
		Tags:          []string{"dns"},
		Rules:         []string{ruleTakeover},
	}
}

func (Takeover) Run(ctx context.Context, env *engine.Env) error {
	host, root, ok := names(env)
	if !ok {
		return nil
	}
	hosts := []string{host}
	seen := map[string]bool{host: true}
	for _, h := range engine.Slice(env.KB, facts.Subdomains) {
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	c := client(env)
	for _, h := range hosts {
		if err := ctx.Err(); err != nil {
			return err
		}
		chain := cnameChain(ctx, c, h)
		if len(chain) == 0 {
			continue
		}
		last := chain[len(chain)-1]
		resolves := len(c.Addrs(ctx, last)) > 0
		data := map[string]string{"host": h, "cname": strings.Join(chain, " -> ")}
		emit := func(conf finding.Confidence) {
			env.Emit(finding.Finding{RuleID: ruleTakeover, Confidence: conf,
				Location: finding.Location{URL: "dns://" + h}, Key: h, Evidence: finding.Evidence{Data: data}})
		}

		svc := matchService(chain)
		if svc == nil {
			// A CNAME into a domain nobody has registered.
			if d, err := publicsuffix.EffectiveTLDPlusOne(last); err == nil && !resolves && d != root && unregistered(ctx, c, d) {
				data["reason"], data["domain"] = "the CNAME's domain is not registered", d
				emit(finding.ConfidenceFirm)
			}
			continue
		}
		data["service"] = svc.Service
		conf := finding.ConfidenceFirm
		if svc.Edge {
			conf = finding.ConfidenceTentative
		}
		switch {
		case svc.NXDomain && !resolves:
			data["reason"] = "the service's name does not resolve"
			emit(conf)
		case svc.re != nil && resolves && allowed(env, h, root):
			ex, err := takeoverFetch(ctx, env, h)
			if err != nil {
				continue
			}
			if m := svc.re.Find(ex.Body); m != nil {
				data["reason"] = "the service answers that the site does not exist"
				data["fingerprint"] = string(m)
				data["url"] = ex.Request.URL.String()
				emit(conf)
			}
		}
	}
	return nil
}

// cnameChain follows host's CNAMEs, returning the targets in order.
func cnameChain(ctx context.Context, c interface {
	CNAME(context.Context, string) (string, bool)
}, host string) []string {
	var chain []string
	name := host
	for range maxCNAMEHops {
		t, ok := c.CNAME(ctx, name)
		if !ok {
			break
		}
		t = strings.ToLower(t)
		chain = append(chain, t)
		name = t
	}
	return chain
}

func matchService(chain []string) *takeoverService {
	for i := len(chain) - 1; i >= 0; i-- {
		for j := range takeoverServices {
			for _, suffix := range takeoverServices[j].CNAME {
				if chain[i] == suffix || strings.HasSuffix(chain[i], "."+suffix) || (!strings.Contains(suffix, ".") && strings.Contains(chain[i], suffix)) {
					return &takeoverServices[j]
				}
			}
		}
	}
	return nil
}

// unregistered reports whether a registrable domain does not exist: its
// SOA query answers NXDOMAIN.
func unregistered(ctx context.Context, c interface {
	Query(context.Context, string, uint16) (*dns.Msg, error)
}, domain string) bool {
	resp, err := c.Query(ctx, domain, dns.TypeSOA)
	return err == nil && resp.Rcode == dns.RcodeNameError
}

// allowed reports whether the scan may request host: within the target's
// registrable domain, and allowed by the scan's host policy.
func allowed(env *engine.Env, host, root string) bool {
	if host != root && !strings.HasSuffix(host, "."+root) {
		return false
	}
	return env.Settings.AllowHost == nil || env.Settings.AllowHost(host) || host == env.Target.Hostname()
}
