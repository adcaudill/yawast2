package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WordPressFileManager{}) }

const ruleWPFileManager = "app.wordpress.cve-2020-25213"

// WordPressFileManager checks WordPress's File Manager plugin for
// CVE-2020-25213 (6.0 to 6.8): it ships elFinder's minimal connector,
// lib/php/connector.minimal.php, which answers anyone, so anyone uploads a
// PHP file into the plugin's files directory and runs it. Exploited
// widely within days of disclosure.
//
// On each WordPress install the pages show, it asks the connector to open
// its root (cmd=open), without a login: elFinder's listing of the
// directory is the finding, with whether it says the directory is
// writable. A read; nothing is uploaded.
type WordPressFileManager struct{}

func (WordPressFileManager) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.wordpress-file-manager",
		Name: "WordPress File Manager elFinder connector (CVE-2020-25213)",
		Description: "On WordPress, asks File Manager's elFinder connector to list its directory without a login: the listing " +
			"means anyone uploads and runs PHP. A read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "wordpress", "upload", "rce"},
		Rules:         []string{ruleWPFileManager},
	}
}

func (WordPressFileManager) Run(ctx context.Context, env *engine.Env) error {
	for _, base := range wordpressBases(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		endpoint := base.ResolveReference(&url.URL{Path: "wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php"}).String()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader("cmd=open&target=l1_Lw&init=1"))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		var v struct {
			Cwd *struct {
				Hash  string `json:"hash"`
				Mime  string `json:"mime"`
				Write int    `json:"write"`
			} `json:"cwd"`
		}
		if json.Unmarshal(ex.Body, &v) != nil || v.Cwd == nil || v.Cwd.Hash != "l1_Lw" || v.Cwd.Mime != "directory" {
			continue
		}
		writable := "no"
		if v.Cwd.Write == 1 {
			writable = "yes"
		}
		ev := ex.Evidence()
		ev.Payload = "cmd=open&target=l1_Lw&init=1"
		ev.Highlight = `"hash":"l1_Lw"`
		ev.Data = map[string]string{"writable": writable, "shown": "File Manager's elFinder connector answered without a login " +
			"with the listing of its files directory: anyone uploads a PHP file there (cmd=upload) and runs it"}
		env.Emit(finding.Finding{RuleID: ruleWPFileManager, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
	}
	return nil
}
