package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WordPressLoginizer{}) }

const ruleWPLoginizer = "app.wordpress.cve-2020-27615"

// WordPressLoginizer checks WordPress sites for the Loginizer plugin's
// CVE-2020-27615 (before 1.6.4): a failed sign-in's username is put in the
// SQL that records it as given, for anyone: the site's database, read
// (time-based) through wp-login.php.
//
// On each WordPress install the pages show, it reads Loginizer's
// readme.txt: a stable tag before 1.6.4 is the finding (tentative). It
// doesn't inject: every try is a failed sign-in, which Loginizer counts
// toward locking the scan's address out (three, by default), and a
// time-based proof needs several. Validated on 1.6.3 in
// test/labs/wordpress-auth (the generic inject.sqli doesn't send the
// sign-in form injections, for the same reason).
type WordPressLoginizer struct{}

func (WordPressLoginizer) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.wordpress-loginizer",
		Name: "WordPress Loginizer SQL injection by version (CVE-2020-27615)",
		Description: "On WordPress, reads the Loginizer plugin's readme.txt: a version before 1.6.4 puts a failed " +
			"sign-in's username in SQL. Version only: no sign-in is tried.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "wordpress", "php", "sqli"},
		Rules:         []string{ruleWPLoginizer},
	}
}

func (WordPressLoginizer) Run(ctx context.Context, env *engine.Env) error {
	fixed, _ := versions.ParseVersion("1.6.4")
	for _, base := range wordpressBases(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := base.ResolveReference(&url.URL{Path: "wp-content/plugins/loginizer/readme.txt"}).String()
		readme, err := env.HTTP.Get(ctx, u)
		if err != nil || readme.Response.StatusCode != http.StatusOK || !bytes.Contains(bytes.ToLower(readme.Body), []byte("loginizer")) {
			continue
		}
		m := wpStableTag.FindSubmatch(readme.Body)
		if m == nil {
			continue
		}
		v, ok := versions.ParseVersion(string(m[1]))
		if !ok || versions.Compare(v, fixed) >= 0 {
			continue
		}
		ev := readme.Evidence()
		ev.Highlight = string(m[0])
		ev.Data = map[string]string{"plugin_version": string(m[1]), "fixed": "1.6.4",
			"shown": "Loginizer's readme gives a version before 1.6.4; no sign-in was tried (each counts toward its lockout)"}
		env.Emit(finding.Finding{RuleID: ruleWPLoginizer, Confidence: finding.ConfidenceTentative,
			Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
	}
	return nil
}
