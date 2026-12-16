package tlscheck

import (
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleHostsInconsistent = "tls.hosts.inconsistent"

func init() { engine.Register(Hosts{}) }

// Hosts compares the TLS configurations of the application's hosts, which
// a scan with --tls-hosts all checks after the target (see scan's
// runTLSHosts): a host offering versions, suites, or groups the target
// doesn't, or lacking ones it has, is set up apart, and usually behind. It
// runs only in that scan's final step.
type Hosts struct{}

func (Hosts) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.hosts",
		Name: "TLS consistency across the application's hosts",
		Description: "With --tls-hosts all, compares the protocol versions, cipher suites, and groups of the application's " +
			"first-party hosts with the target's, and reports the hosts that differ.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls", "http"},
		Rules:         []string{ruleHostsInconsistent},
	}
}

func (Hosts) Run(_ context.Context, env *engine.Env) error {
	hosts, target := env.Settings.TLSHosts, env.Settings.TLSTarget
	base, ok := hosts[target]
	if !ok || len(hosts) < 2 {
		return nil
	}
	var addrs []string
	for a := range hosts {
		if a != target {
			addrs = append(addrs, a)
		}
	}
	sort.Strings(addrs)
	data := map[string]string{"target": target}
	var differing []string
	for _, a := range addrs {
		if diffs := tlsDiff(base, hosts[a]); len(diffs) > 0 {
			data[a] = strings.Join(diffs, "; ")
			differing = append(differing, a)
		}
	}
	if len(differing) == 0 {
		return nil
	}
	data["hosts"] = strings.Join(differing, ", ")
	data["how"] = "each host's protocol versions, cipher suites, and groups, as tls.config enumerated them, compared with the target's"
	emit(env, finding.Finding{RuleID: ruleHostsInconsistent, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: env.Target.String()},
		Evidence: finding.Evidence{Highlight: strings.Join(differing, ", "), Data: data}})
	return nil
}

// tlsDiff describes how h differs from base.
func tlsDiff(base, h engine.HostTLS) []string {
	var out []string
	more, fewer := setDiff(h.Versions, base.Versions), setDiff(base.Versions, h.Versions)
	if len(more) > 0 {
		out = append(out, "also offers "+strings.Join(more, ", "))
	}
	if len(fewer) > 0 {
		out = append(out, "doesn't offer "+strings.Join(fewer, ", "))
	}
	for _, v := range h.Versions {
		if !slices.Contains(base.Versions, v) {
			continue
		}
		if add := setDiff(h.Suites[v], base.Suites[v]); len(add) > 0 {
			out = append(out, v+" suites also: "+strings.Join(add, ", "))
		}
		if miss := setDiff(base.Suites[v], h.Suites[v]); len(miss) > 0 {
			out = append(out, v+" suites without: "+strings.Join(miss, ", "))
		}
	}
	var kinds []string
	for k := range h.Groups {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		if add := setDiff(h.Groups[k], base.Groups[k]); len(add) > 0 && len(base.Groups[k]) > 0 {
			out = append(out, "groups ("+k+") also: "+strings.Join(add, ", "))
		}
		if miss := setDiff(base.Groups[k], h.Groups[k]); len(miss) > 0 {
			out = append(out, "groups ("+k+") without: "+strings.Join(miss, ", "))
		}
	}
	return out
}

// setDiff is what a has that b doesn't, in a's order.
func setDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}
