package scan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// maxTLSHosts is how many of the application's other hosts --tls-hosts all
// checks; tlsHostsParallel how many at once.
const (
	maxTLSHosts      = 20
	tlsHostsParallel = 2
)

// TLSHostCheck keeps the checks --tls-hosts all runs against each of the
// application's other hosts: the TLS checks, without HTTP, DNS, or mail
// ones.
func TLSHostCheck(m engine.Meta) bool {
	return slices.Contains(m.Tags, "tls") && !slices.Contains(m.Tags, "http") && !slices.Contains(m.Tags, "smtp") &&
		!slices.Contains(m.Tags, "mail-client") && !strings.HasPrefix(m.ID, "dns.") && !strings.HasPrefix(m.ID, "mail.")
}

// runTLSHosts runs the TLS checks against the application's first-party
// hosts that http.origins found (those the policy allows, up to
// maxTLSHosts), merges what they find into rep, then has tls.hosts compare
// the hosts' configurations. Third-party hosts are listed, not scanned:
// scanning the application doesn't make their servers a target.
func (p *Plan) runTLSHosts(ctx context.Context, obs engine.Observer, rep *finding.Report) error {
	targetAddr := hostPort(p.Config.Target)
	var hosts, third []string
	for _, o := range rep.Observations {
		if o.Kind != "http.origins" {
			continue
		}
		for addr, kind := range o.Data {
			switch {
			case addr == targetAddr:
			case kind != "first party":
				third = append(third, addr)
			default:
				h, _, _ := net.SplitHostPort(addr)
				if p.Config.Settings.AllowHost != nil && !p.Config.Settings.AllowHost(h) {
					p.notes = append(p.notes, h+"'s TLS was not checked: it is not an allowed target")
					continue
				}
				hosts = append(hosts, addr)
			}
		}
	}
	sort.Strings(hosts)
	if len(third) > 0 {
		sort.Strings(third)
		what := fmt.Sprintf("%d third-party hosts it uses were", len(third))
		if len(third) == 1 {
			what = "a third-party host it uses was"
		}
		p.notes = append(p.notes, "--tls-hosts all checked the application's own hosts; "+what+" not scanned (http.origins lists them)")
	}
	if len(hosts) > maxTLSHosts {
		p.notes = append(p.notes, fmt.Sprintf("--tls-hosts all checked the first %d of %d first-party hosts", maxTLSHosts, len(hosts)))
		hosts = hosts[:maxTLSHosts]
	}
	if len(hosts) == 0 {
		return nil
	}
	filter := &eventFilter{obs: obs, started: true}
	reports := make([]*finding.Report, len(hosts))
	errs := make([]error, len(hosts))
	sem := make(chan struct{}, tlsHostsParallel)
	var wg sync.WaitGroup
	for i, addr := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			c := p.Config
			c.Target = &url.URL{Scheme: "https", Host: addr, Path: "/"}
			c.Checks, c.Skipped, c.TargetRedirect = p.tlsHostChecks, nil, nil
			c.Label = addr
			c.Observer = filter
			reports[i], errs[i] = engine.Run(ctx, c)
		}()
	}
	wg.Wait()
	var err error
	for i, r := range reports {
		if r != nil {
			merge(rep, r)
		}
		if errs[i] != nil && err == nil {
			err = errs[i]
		}
	}

	// tls.hosts compares the configurations, in a step of its own.
	i := slices.IndexFunc(engine.Registered(), func(c engine.Check) bool { return c.Meta().ID == "tls.hosts" })
	if i < 0 {
		return err
	}
	cmp := engine.Registered()[i]
	c := p.Config
	c.Checks, c.Skipped, c.TargetRedirect = []engine.Check{cmp}, nil, nil
	c.Observer = filter
	c.Settings.TLSHosts, c.Settings.TLSTarget = hostConfigs(rep), targetAddr
	if final, ferr := engine.Run(ctx, c); final != nil {
		final.Checks = nil // the step itself isn't a check the report needs twice
		merge(rep, final)
	} else if err == nil {
		err = ferr
	}
	return err
}

// hostConfigs reads each host's TLS configuration from the report's
// tls.protocol and tls.groups observations.
func hostConfigs(rep *finding.Report) map[string]engine.HostTLS {
	out := map[string]engine.HostTLS{}
	get := func(addr string) engine.HostTLS {
		h, ok := out[addr]
		if !ok {
			h = engine.HostTLS{Suites: map[string][]string{}, Groups: map[string][]string{}}
		}
		return h
	}
	for _, o := range rep.Observations {
		switch o.Kind {
		case "tls.protocol":
			h := get(o.Subject)
			if !slices.Contains(h.Versions, o.Value) {
				h.Versions = append(h.Versions, o.Value)
			}
			h.Suites[o.Value] = o.Items
			out[o.Subject] = h
		case "tls.groups":
			h := get(o.Subject)
			h.Groups[o.Value] = o.Items
			out[o.Subject] = h
		}
	}
	return out
}

// hostPort is u's host and port, the port defaulting to its scheme's.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
