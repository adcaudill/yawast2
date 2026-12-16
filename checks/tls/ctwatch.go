package tlscheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleCTCAAViolation = "tls.ct.caa-violation"

// ctAPI is Cert Spotter's issuances endpoint (a variable for tests).
var ctAPI = "https://api.certspotter.com/v1/issuances"

// ctMaxPages bounds the pages read: Cert Spotter allows ten requests an
// hour without a key.
const ctMaxPages = 5

// ctRecent is how recently a certificate must have been issued for a CAA
// mismatch to be firm: CAA is checked at issuance, and records change.
const ctRecent = 30 * 24 * time.Hour

func init() { engine.Register(CTWatch{}) }

// CTWatch, with --ct-watch, looks up the host's unexpired, unrevoked
// certificates (its own name and its subdomains') in Certificate
// Transparency logs through SSLMate's Cert Spotter API, and compares each
// issuer with the CAA records that govern each of its names today
// (RFC 8659): a certificate from a CA they don't allow is either
// mis-issued or issued before the records changed. It records the issuers
// and the subdomain names the logs show (an inventory, which can turn up
// forgotten services). It sends the host name to SSLMate, and nothing to
// the target.
type CTWatch struct{}

func (CTWatch) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.ct-watch",
		Name: "Certificate Transparency watch",
		Description: "With --ct-watch, lists the host's unexpired certificates in CT logs (via Cert Spotter) by issuer, " +
			"and reports those whose issuer the domain's CAA records don't allow.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls"},
		Rules:         []string{ruleCTCAAViolation},
		Observes:      []string{"tls.ct"},
	}
}

// ctIssuance is one certificate from Cert Spotter.
type ctIssuance struct {
	ID         string    `json:"id"`
	CertSHA256 string    `json:"cert_sha256"`
	DNSNames   []string  `json:"dns_names"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Revoked    bool      `json:"revoked"`
	Issuer     struct {
		FriendlyName string   `json:"friendly_name"`
		Name         string   `json:"name"`
		CAADomains   []string `json:"caa_domains"`
	} `json:"issuer"`
}

func (CTWatch) Run(ctx context.Context, env *engine.Env) error {
	if !env.Settings.CTWatch {
		return nil
	}
	host := strings.ToLower(env.Target.Hostname())
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	certs, err := ctIssuances(ctx, env, host)
	if err != nil {
		env.Note("the Certificate Transparency lookup failed: " + err.Error())
		if len(certs) == 0 {
			return nil
		}
	}
	now := time.Now()
	byIssuer := map[string]int{}
	names := map[string]bool{}
	caa := newCAACache(env)
	for _, c := range certs {
		if c.Revoked || c.NotAfter.Before(now) {
			continue
		}
		issuer := c.Issuer.FriendlyName
		if issuer == "" {
			issuer = c.Issuer.Name
		}
		byIssuer[issuer]++
		for _, n := range c.DNSNames {
			if n = strings.ToLower(n); n != host {
				names[n] = true
			}
		}
		if len(c.Issuer.CAADomains) == 0 {
			continue // an issuer with no known CAA domains can't be judged
		}
		var refused []string
		for _, n := range c.DNSNames {
			allowed, ok := caa.allowed(ctx, n)
			if ok && !slices.ContainsFunc(c.Issuer.CAADomains, func(d string) bool { return slices.Contains(allowed, strings.ToLower(d)) }) {
				refused = append(refused, n+" (allows "+orNone(allowed)+")")
			}
		}
		if len(refused) == 0 {
			continue
		}
		conf, when := finding.ConfidenceFirm, "issued in the last 30 days, so after any recent change to the records"
		if now.Sub(c.NotBefore) > ctRecent {
			conf, when = finding.ConfidenceTentative, "issued more than 30 days ago: the records may have changed since, "+
				"which would make this history rather than mis-issuance"
		}
		emit(env, finding.Finding{RuleID: ruleCTCAAViolation, Confidence: conf,
			Location: finding.Location{URL: siteURL(env, env.Target.Host)}, Key: c.CertSHA256,
			Evidence: finding.Evidence{Highlight: issuer, Data: map[string]string{
				"certificate_sha256": c.CertSHA256, "names": strings.Join(c.DNSNames, ", "), "issuer": c.Issuer.Name,
				"issuer_caa_domains": strings.Join(c.Issuer.CAADomains, ", "), "not_allowed_for": strings.Join(refused, "; "),
				"not_before": c.NotBefore.UTC().Format("2006-01-02"), "not_after": c.NotAfter.UTC().Format("2006-01-02"),
				"when": when, "crt_sh": "https://crt.sh/?sha256=" + c.CertSHA256,
			}}})
	}
	if len(byIssuer) == 0 {
		return nil
	}
	var items []string
	total := 0
	for issuer, n := range byIssuer {
		items = append(items, fmt.Sprintf("%s: %d", issuer, n))
		total += n
	}
	sort.Strings(items)
	data := map[string]string{"source": "SSLMate Cert Spotter"}
	if len(names) > 0 {
		var list []string
		for n := range names {
			list = append(list, n)
		}
		sort.Strings(list)
		if len(list) > 100 {
			data["names_shown"] = "100 of " + fmt.Sprint(len(list))
			list = list[:100]
		}
		data["other_names"] = strings.Join(list, ", ")
	}
	env.Observe(finding.Observation{Kind: "tls.ct", Subject: host,
		Value: fmt.Sprintf("%d unexpired certificates from %d issuers", total, len(byIssuer)), Items: items, Data: data})
	return nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "no CA"
	}
	return strings.Join(s, ", ")
}

// ctIssuances reads the host's (and its subdomains') certificates from
// Cert Spotter, page by page, up to ctMaxPages.
func ctIssuances(ctx context.Context, env *engine.Env, host string) ([]ctIssuance, error) {
	var out []ctIssuance
	after := ""
	for range ctMaxPages {
		q := url.Values{"domain": {host}, "include_subdomains": {"true"},
			"expand": {"dns_names", "issuer", "issuer.caa_domains"}}
		if after != "" {
			q.Set("after", after)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ctAPI+"?"+q.Encode(), nil)
		if err != nil {
			return out, err
		}
		if key := os.Getenv("CERTSPOTTER_API_KEY"); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return out, err
		}
		switch ex.Response.StatusCode {
		case http.StatusOK:
		case http.StatusTooManyRequests:
			return out, fmt.Errorf("the rate limit of Cert Spotter's API was reached (set CERTSPOTTER_API_KEY for a higher one)")
		default:
			var e struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(ex.Body, &e) == nil && e.Message != "" {
				return out, fmt.Errorf("the Cert Spotter API answered %s: %s", ex.Response.Status, e.Message)
			}
			return out, fmt.Errorf("the Cert Spotter API answered %s", ex.Response.Status)
		}
		var page []ctIssuance
		if err := json.Unmarshal(ex.Body, &page); err != nil {
			return out, fmt.Errorf("the Cert Spotter API's answer: %w", err)
		}
		out = append(out, page...)
		if len(page) == 0 || !strings.Contains(ex.Response.Header.Get("Link"), `rel="next"`) {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
	return out, nil
}

// caaCache finds the CAA records that govern a name (RFC 8659's tree
// climb) and what they allow, once per name.
type caaCache struct {
	c    *dnsx.Client
	mu   sync.Mutex
	sets map[string]caaSet
}

type caaSet struct {
	issue, wild       []string
	found, iset, wset bool // records found; issue records among them; issuewild records among them
}

func newCAACache(env *engine.Env) *caaCache {
	c := env.Settings.DNS
	if c == nil {
		c = dnsx.New(nil)
	}
	return &caaCache{c: c, sets: map[string]caaSet{}}
}

// allowed returns the CA domains the CAA records allow to issue for name,
// and false when nothing restricts it (no records, or none of the kind
// that applies) or the records couldn't be read. A wildcard follows
// issuewild records when there are any, else issue records (RFC 8659
// §4.3); other names follow issue records alone.
func (k *caaCache) allowed(ctx context.Context, name string) ([]string, bool) {
	wildcard := strings.HasPrefix(name, "*.")
	base := strings.TrimPrefix(strings.ToLower(name), "*.")
	s, ok := k.lookup(ctx, base)
	switch {
	case !ok || !s.found:
		return nil, false
	case wildcard && s.wset:
		return s.wild, true
	case s.iset:
		return s.issue, true
	}
	return nil, false
}

func (k *caaCache) lookup(ctx context.Context, name string) (caaSet, bool) {
	k.mu.Lock()
	if s, ok := k.sets[name]; ok {
		k.mu.Unlock()
		return s, true
	}
	k.mu.Unlock()
	var s caaSet
	for n := name; n != ""; {
		resp, err := k.c.Query(ctx, n, dns.TypeCAA)
		if err != nil {
			return caaSet{}, false // a failed lookup: no judgment
		}
		for _, rr := range resp.Answer {
			caa, ok := rr.(*dns.CAA)
			if !ok {
				continue
			}
			value := strings.ToLower(strings.TrimSpace(strings.SplitN(caa.Value, ";", 2)[0]))
			switch strings.ToLower(caa.Tag) {
			case "issue":
				s.found, s.iset = true, true
				if value != "" {
					s.issue = append(s.issue, value)
				}
			case "issuewild":
				s.found, s.wset = true, true
				if value != "" {
					s.wild = append(s.wild, value)
				}
			}
		}
		if s.found {
			break
		}
		_, parent, more := strings.Cut(n, ".")
		if !more || !strings.Contains(parent, ".") {
			break // stop above the registrable domain's parent
		}
		n = parent
	}
	k.mu.Lock()
	k.sets[name] = s
	k.mu.Unlock()
	return s, true
}
