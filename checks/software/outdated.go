// Package software reports outdated and unsupported server software.
package software

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	sw "github.com/adcaudill/yawast2/internal/software"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Outdated{}) }

const (
	ruleOutdated    = "software.outdated"
	ruleUnsupported = "software.unsupported"
)

// Outdated identifies products and versions from headers, error pages, and
// application fingerprints across every collected response, and compares
// them with the newest releases, and the dates support for their release
// lines ends (internal/versions).
//
// Each product/version pair is reported once. Versions from banners that
// show an OS distribution package are reported as tentative, because
// distributions backport security fixes without changing the version.
type Outdated struct{}

func (Outdated) Meta() engine.Meta {
	return engine.Meta{
		ID:   "software.versions",
		Name: "Outdated software",
		Description: "Identifies server and application versions (Apache, nginx, IIS, PHP, ASP.NET, Tomcat, " +
			"WordPress, Jenkins, Kibana, Jira, Confluence, and more) and reports those behind the current release or on a release line whose support has ended.",
		// Final: versions also come from pages later checks fetch
		// (apps.wordpress's wp-login.php, discovery.phpinfo's pages).
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"software", "versions"},
		Rules:         []string{ruleOutdated, ruleUnsupported},
		Observes:      []string{"technology"},
	}
}

// oldData is the age past which the version data has missed enough releases
// to say so.
const oldData = 90 * 24 * time.Hour

func (Outdated) Run(_ context.Context, env *engine.Env) error {
	db := env.Settings.Versions
	if db == nil {
		var err error
		if db, err = versions.Embedded(); err != nil {
			return err
		}
	}

	env.UseData(db.Source)

	// Deterministic order, so the reported location of a version seen on
	// several pages is stable across runs.
	exchanges := facts.SortedPages(env.KB)
	errPages := engine.Slice(env.KB, facts.ErrorPages)
	sort.SliceStable(errPages, func(i, j int) bool { return errPages[i].Request.URL.Path < errPages[j].Request.URL.Path })
	exchanges = append(exchanges, errPages...)

	seen := map[string]bool{}
	for _, ex := range exchanges {
		for _, d := range sw.Identify(ex) {
			key := d.Product + "@" + d.Version
			if seen[key] {
				continue
			}
			seen[key] = true
			res := db.Check(sw.DataKey(d.Product, d.Version), d.Version)
			env.Log.Debug("version check", "product", d.Product, "version", d.Version, "status", res.Status, "reason", res.Reason)
			obs := map[string]string{"category": sw.Categories[d.Product], "source": d.Source,
				"url": ex.Request.URL.String(), "status": res.Status.String()}
			if d.Distro != "" {
				obs["distro"] = d.Distro
			}
			if res.Latest != "" {
				obs["latest"] = res.Latest
			}
			if res.EOL != "" {
				obs["end_of_life"] = res.EOL
			}
			env.Observe(finding.Observation{Kind: "technology", Subject: d.Name, Value: d.Version, Data: obs})

			var rule, title string
			switch res.Status {
			case versions.Outdated:
				rule, title = ruleOutdated, "Outdated Software: "
			case versions.Unsupported:
				rule, title = ruleUnsupported, "Unsupported Software: "
			default:
				continue
			}

			conf := finding.ConfidenceFirm
			data := map[string]string{
				"product": d.Name, "version": d.Version, "latest": res.Latest,
				"source": d.Source, "reason": res.Reason,
			}
			if res.EOL != "" {
				data["end_of_life"] = res.EOL
			}
			if d.Distro != "" {
				conf = finding.ConfidenceTentative
				data["distro"] = d.Distro
				data["note"] = "distribution packages often include backported security fixes; verify against the vendor's advisories"
			}
			ev := ex.Evidence()
			ev.Highlight = d.Raw
			ev.Data = data
			loc := finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method}
			if d.Source == "error page" {
				// The probed path is random; anchor to the site root so the
				// fingerprint is stable.
				root := *env.Target
				root.Path, root.RawQuery = "/", ""
				loc.URL = root.String()
			}
			env.Emit(finding.Finding{
				RuleID:     rule,
				Title:      title + d.Name + " " + d.Version,
				Confidence: conf,
				Location:   loc,
				Key:        key,
				Evidence:   ev,
			})
		}
	}
	if age := db.Age(); age > oldData && len(seen) > 0 {
		env.Note(fmt.Sprintf("the data on software versions is %d days old: newer releases aren't known to it "+
			"(update yawast, or use --versions latest)", int(age.Hours()/24)))
	}
	return nil
}
