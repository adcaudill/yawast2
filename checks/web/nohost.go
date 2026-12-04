package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(NoHost{}) }

const ruleNoHostIP = "http.internal-ip.no-host"

// maxNoHostDirs bounds how many crawled directories are probed.
const maxNoHostDirs = 3

// NoHost sends HTTP/1.0 requests without a Host header. Servers that build
// absolute URLs from their own address (redirects for directories requested
// without a trailing slash, Content-Location headers, error pages) then
// disclose internal IP addresses, a long-standing IIS and load-balancer
// behavior. It requests "/" and a few crawled directories without their
// trailing slash.
type NoHost struct{}

func (NoHost) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.no-host",
		Name: "Internal IP via requests without Host",
		Description: "Sends HTTP/1.0 requests without a Host header and looks for private IP addresses in " +
			"redirects, Content-Location, other headers, and the body.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"disclosure"},
		Rules:         []string{ruleNoHostIP},
	}
}

// crawledDirs returns directories of crawled pages, without trailing slash.
func crawledDirs(env *engine.Env) []string {
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		p := ex.Request.URL.Path
		dir := p
		if !strings.HasSuffix(p, "/") {
			dir = path.Dir(p)
		}
		dir = strings.TrimSuffix(dir, "/")
		if dir != "" && dir != "." {
			seen[dir] = true
		}
	}
	dirs := make([]string, 0, len(seen))
	for d := range seen {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return dirs
}

func (NoHost) Run(ctx context.Context, env *engine.Env) error {
	targetIP := net.ParseIP(env.Target.Hostname())
	paths := []string{"/"}
	for _, d := range crawledDirs(env) {
		if len(paths) > maxNoHostDirs {
			break
		}
		paths = append(paths, d)
	}

	reported := map[string]bool{}
	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		ex, err := env.HTTP.Raw(ctx, env.Target, http.MethodGet, p)
		if errors.Is(err, httpx.ErrProxied) {
			env.Log.Info("skipping requests without Host: a proxy is configured")
			return nil
		}
		if err != nil {
			env.Log.Debug("request without Host failed", "path", p, "err", err)
			continue
		}
		for _, ip := range privateIPs(responseText(ex), targetIP) {
			if reported[ip.String()] {
				continue
			}
			reported[ip.String()] = true
			where := "body"
			for _, h := range []string{"Location", "Content-Location"} {
				if strings.Contains(ex.Response.Header.Get(h), ip.String()) {
					where = h + " header"
					break
				}
			}
			ev := ex.Evidence()
			ev.Highlight = ip.String()
			ev.Data = map[string]string{"ip": ip.String(), "found_in": where, "path": p}
			env.Emit(finding.Finding{
				RuleID:     ruleNoHostIP,
				Confidence: finding.ConfidenceCertain,
				Location:   finding.Location{URL: env.Target.String(), Method: http.MethodGet},
				Key:        ip.String(),
				Evidence:   ev,
			})
		}
	}
	return nil
}
