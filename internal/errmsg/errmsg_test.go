package errmsg

import (
	"strings"
	"testing"
)

func TestEmbeddedRulesCompile(t *testing.T) {
	rules, skipped, err := Parse(embeddedRules)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) > 0 {
		t.Errorf("skipped rules: %v", skipped)
	}
	if len(rules) < 90 {
		t.Errorf("only %d rules", len(rules))
	}
}

func TestFindPrefersSpecificMatch(t *testing.T) {
	got := Find(Default(), []byte("java.lang.NumberFormatException: x\n\tat java.lang.Integer.parseInt(Integer.java:580)"), "text/html")
	if len(got) != 1 || got[0].Text != "java.lang.NumberFormatException" {
		t.Errorf("got %+v", got)
	}
}

func TestFind(t *testing.T) {
	rules := Default()
	tests := []struct {
		name, ct, body string
		platforms      []string
	}{
		{"aspnet", "text/html", `<h2><i>Object reference not set to an instance of an object.</i></h2>
			[NullReferenceException: Object reference not set to an instance of an object.]
			Xenon.Reports.Page_Load(Object sender, EventArgs e) in C:\inetpub\xenon\Reports.aspx.cs:line 42`, []string{"ASP.Net"}},
		{"python", "text/plain", "Traceback (most recent call last):\n  File \"/srv/app/orders.py\", line 18, in get\nKeyError: 'id'", []string{"Python"}},
		{"java", "text/html", "java.lang.NumberFormatException: For input string: \"x\"\n\tat java.lang.Integer.parseInt(Integer.java:580)", []string{"Java"}},
		{"php", "text/html", "<b>Warning</b>:  include(config.php): failed in <b>/var/www/index.php</b> on line <b>12</b>", []string{"PHP"}},
		// JavaScript source and inline scripts are code, not errors.
		{"js file", "application/javascript", `throw new Error("TypeError: bad"); // app.js:10:5`, nil},
		{"inline script", "text/html", `<script>if (e instanceof TypeError) console.log("TypeError: " + e)</script><p>ok</p>`, nil},
		// Hashes containing WebSEAL codes are not WebSEAL errors.
		{"hash", "text/html", `<script src="/app.38cf025a91.js"></script><link href="/s.f38cf025a.css">`, nil},
		{"webseal", "text/html", `<p>Error code: 38cf0427</p>`, []string{"WebSEAL"}},
		{"image", "image/png", "java.lang.NullPointerException", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Find(rules, []byte(tt.body), tt.ct)
			var platforms []string
			for _, m := range got {
				platforms = append(platforms, m.Rule.Platform)
				if m.Text == "" || m.Context == "" {
					t.Errorf("empty match text/context: %+v", m)
				}
			}
			if len(platforms) != len(tt.platforms) {
				t.Fatalf("platforms %v, want %v", platforms, tt.platforms)
			}
			for i := range platforms {
				if platforms[i] != tt.platforms[i] {
					t.Errorf("platforms %v, want %v", platforms, tt.platforms)
				}
			}
		})
	}
}

// TestJavaFramesAreNotDotNet: "at x.Y(Native Method)" has a .NET frame's
// shape; a .NET frame after it is still found.
func TestJavaFramesAreNotDotNet(t *testing.T) {
	java := "at sun.management.ThreadImpl.dumpThreads0(Native Method)\n at java.lang.Thread.run(Unknown Source)"
	for _, m := range Find(Default(), []byte(java), "text/plain") {
		if m.Rule.Platform == "ASP.Net" {
			t.Errorf("Java frame as ASP.Net: %q", m.Text)
		}
	}
	dotnet := java + "\n at System.Web.UI.Page.ProcessRequest(HttpContext context)"
	found := false
	for _, m := range Find(Default(), []byte(dotnet), "text/plain") {
		found = found || (m.Rule.Platform == "ASP.Net" && strings.Contains(m.Text, "ProcessRequest"))
	}
	if !found {
		t.Error(".NET frame after Java ones not found")
	}
}

// TestNodeSQLite: Node's sqlite3 driver's errors (Directus's, through Knex).
func TestNodeSQLite(t *testing.T) {
	body := `{"errors":[{"message":"select * from folders order by name' asc - SQLITE_ERROR: no such column: folders.name'"}]}`
	got := Find(Default(), []byte(body), "application/json")
	if len(got) != 1 || got[0].Rule.Platform != "SQLite" {
		t.Errorf("got %+v", got)
	}
}

// TestOverridesMatchUpstream: every override's key is a pattern in the
// embedded upstream file. When the weekly refresh changes one, this fails,
// and the override (a fix of yawast's) is looked at rather than silently
// dropped.
func TestOverridesMatchUpstream(t *testing.T) {
	patterns := map[string]bool{}
	for _, l := range strings.Split(string(embeddedRules), "\n") {
		if f := strings.Split(strings.TrimRight(l, "\r"), "\t"); len(f) >= 5 {
			patterns[f[0]] = true
		}
	}
	for k := range overrides {
		if !patterns[k] {
			t.Errorf("override for a pattern upstream no longer has (update or drop it): %.80s", k)
		}
	}
}

// TestLocalRules: yawast's own rules are read, after upstream's, and
// upstream's ASP.NET stack frame (overridden) keeps its offset on its own
// line: a frame-shaped line followed by one starting "+42" isn't one.
func TestLocalRules(t *testing.T) {
	rules := Default()
	if m := Find(rules, []byte("SQLITE_ERROR: no such column: yw"), "text/plain"); len(m) == 0 || m[0].Rule.Platform != "SQLite" {
		t.Errorf("Node sqlite3 error not matched: %v", m)
	}
	split := "Example.Thing.Run(String name)\n+42 more"
	aspnet := "Example.Web.Controllers.HomeController.Index(Int32 id) +42"
	for text, want := range map[string]bool{aspnet: true, split: false} {
		got := false
		for _, m := range Find(rules, []byte(text), "text/plain") {
			got = got || m.Rule.Platform == "ASP.Net"
		}
		if got != want {
			t.Errorf("ASP.Net rule on %q: %v, want %v", text, got, want)
		}
	}
}
