package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WordPressSocialWarfare{}) }

const ruleWPSocialWarfare = "app.wordpress.cve-2019-9978"

// WordPressSocialWarfare checks WordPress's Social Warfare plugin for
// CVE-2019-9978 (before 3.5.3): a debugging switch,
// ?swp_debug=load_options&swp_url=URL, fetches the URL for anyone and
// evaluates what it finds between <pre> tags as PHP. Exploited widely.
//
// On each WordPress install the pages show, where Social Warfare's
// readme.txt names a release before 3.5.3 (firm: the release), with
// --oob it asks admin-post.php to load options from the out-of-band host:
// the fetch makes it certain. The host's answer holds no <pre>, so the
// plugin evaluates "return ;" and changes nothing (it answers "No changes
// made").
type WordPressSocialWarfare struct{}

func (WordPressSocialWarfare) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.wordpress-social-warfare",
		Name: "WordPress Social Warfare remote file evaluation (CVE-2019-9978)",
		Description: "On WordPress with Social Warfare before 3.5.3, and with --oob, has swp_url fetch the out-of-band host: the " +
			"fetch means anyone has the site evaluate PHP from a URL. Nothing is evaluated or changed.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "wordpress", "rce", "rfi"},
		Rules:         []string{ruleWPSocialWarfare},
	}
}

func (WordPressSocialWarfare) Run(ctx context.Context, env *engine.Env) error {
	fixed, _ := versions.ParseVersion("3.5.3")
	for _, base := range wordpressBases(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		readme, err := env.HTTP.Get(ctx, base.ResolveReference(&url.URL{Path: "wp-content/plugins/social-warfare/readme.txt"}).String())
		if err != nil || readme.Response.StatusCode != http.StatusOK || !bytes.Contains(readme.Body, []byte("Social Warfare")) {
			continue
		}
		m := wpStableTag.FindSubmatch(readme.Body)
		if m == nil {
			continue
		}
		version := string(m[1])
		if v, ok := versions.ParseVersion(version); !ok || versions.Compare(v, fixed) >= 0 {
			continue
		}
		endpoint := base.ResolveReference(&url.URL{Path: "wp-admin/admin-post.php"}).String()
		loc := finding.Location{URL: endpoint, Method: http.MethodGet, Parameter: "swp_url", ParameterIn: string(inject.LocQuery)}
		data := map[string]string{"plugin_version": version}
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			d := map[string]string{"plugin_version": version, "shown": "Social Warfare fetched the URL swp_url named, for anyone: " +
				"what it finds between <pre> tags there it evaluates as PHP (the out-of-band host's answer had none: nothing ran)"}
			return finding.Finding{RuleID: ruleWPSocialWarfare, Confidence: finding.ConfidenceCertain, Location: loc,
				Evidence: inject.OOBEvidence(sent, payload, is, d)}, true
		})
		if ok {
			payload = "swp_debug=load_options&swp_url=http://" + host + "/yawast"
			if ex, err := env.HTTP.Get(ctx, endpoint+"?"+payload); err == nil {
				sent.Sent(ex)
			}
		}
		data["shown"] = "Social Warfare's readme names a release before 3.5.3, whose swp_url fetches a URL for anyone and " +
			"evaluates what it finds as PHP; --oob confirms it, by the site fetching the out-of-band host"
		ev := readme.Evidence()
		ev.Highlight = "Stable tag: " + version
		ev.Data = data
		env.Emit(finding.Finding{RuleID: ruleWPSocialWarfare, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
	}
	return nil
}
