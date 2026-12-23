package software_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/software"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const fixture = `{"format": 1, "products": {
		"apache_httpd": {"latest": "2.4.71", "lines": {"2.4": {"latest": "2.4.71"}}},
		"nginx": {"latest": "1.31.10", "lines": {"1.31": {"latest": "1.31.10"}}},
		"wordpress": {"latest": "7.1.5", "older": "outdated"},
		"php": {"latest": "8.6.0", "lines": {"8.6": {"latest": "8.6.0"}, "8.5": {"latest": "8.5.13"}, "8.4": {"latest": "8.4.28"}}},
		"apache_tomcat": {"latest": "11.0.29", "lines": {"11.0": {"latest": "11.0.29"}, "10.1": {"latest": "10.1.62"}, "9.0": {"latest": "9.0.124"}}},
		"iis": {"latest": "10.0", "lines": {"10.0": {"latest": "10.0"}}},
		"aspnet": {"latest": "4.0.30319", "lines": {"4.0": {"latest": "4.0.30319"}}},
		"aspnet_mvc": {"latest": "5.2", "lines": {"5.2": {"latest": "5.2"}}}
	}}`

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1 PHP/8.4.1")
		fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 6.8.2"></head><body>
			<a href="/aspnet">a</a> <a href="/current">c</a> <a href="/post">p</a> <a href="/feed/">f</a></body></html>`)
	})
	mux.HandleFunc("/aspnet", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "2.0.50727")
		w.Header().Set("X-AspNetMvc-Version", "5.2")
		w.Header().Set("X-Powered-By", "PHP/7.4.33")
		fmt.Fprint(w, "ok")
	})
	// Current versions: no findings.
	mux.HandleFunc("/current", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.31.10")
		fmt.Fprint(w, "ok")
	})
	// A page that mentions a server banner in its text: not a detection.
	mux.HandleFunc("/post", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<p>Upgrading from <center>nginx/1.2.3</center> was easy.</p>")
	})
	mux.HandleFunc("/feed/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml; charset=UTF-8")
		fmt.Fprint(w, `<rss><channel><generator>https://wordpress.org/?v=6.8.2</generator></channel></rss>`)
	})
	// Default Tomcat error page for unknown paths.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(404)
		fmt.Fprint(w, `<html><body><h1>HTTP Status 404 – Not Found</h1><hr class="line" /><h3>Apache Tomcat/9.0.31</h3></body></html>`)
	})
	return httptest.NewServer(mux)
}

func TestOutdated(t *testing.T) {
	db, err := versions.Parse([]byte(fixture), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	srv := newApp()
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Versions: db},
		recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, discovery.Files{}, software.Outdated{})

	type want struct {
		rule string
		conf finding.Confidence
	}
	expected := map[string]want{
		"apache_httpd@2.4.29":  {"software.outdated", finding.ConfidenceTentative}, // (Ubuntu) banner
		"php@8.4.1":            {"software.outdated", finding.ConfidenceTentative}, // same banner
		"php@7.4.33":           {"software.unsupported", finding.ConfidenceFirm},
		"aspnet@2.0.50727":     {"software.unsupported", finding.ConfidenceFirm},
		"wordpress@6.8.2":      {"software.outdated", finding.ConfidenceFirm}, // generator + feed, once
		"apache_tomcat@9.0.31": {"software.outdated", finding.ConfidenceFirm},
	}
	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		if !strings.HasPrefix(f.RuleID, "software.") {
			continue
		}
		if _, dup := got[f.Key]; dup {
			t.Errorf("%s reported twice", f.Key)
		}
		got[f.Key] = f
	}
	for key, w := range expected {
		f, ok := got[key]
		if !ok || f.RuleID != w.rule || f.Confidence != w.conf {
			t.Errorf("%s: got %s/%s, want %s/%s", key, f.RuleID, f.Confidence, w.rule, w.conf)
		}
	}
	for key := range got {
		if _, ok := expected[key]; !ok {
			t.Errorf("unexpected: %s %s", key, got[key].RuleID)
		}
	}
	if f := got["apache_tomcat@9.0.31"]; f.Location.URL != srv.URL+"/" || f.Evidence.Data["latest"] != "9.0.124" {
		t.Errorf("tomcat finding: %s %v", f.Location.URL, f.Evidence.Data)
	}
	if f := got["php@8.4.1"]; f.Evidence.Data["distro"] != "Ubuntu" || f.Title != "Outdated Software: PHP 8.4.1" {
		t.Errorf("php finding: %q %v", f.Title, f.Evidence.Data)
	}
	if len(rep.DataSources) != 1 || rep.DataSources[0].Origin != "fixture" {
		t.Errorf("data sources: %+v", rep.DataSources)
	}

	// Every detection is an observation, including current versions (which
	// have no finding) and products the data does not cover.
	tech := map[string]string{}
	for _, o := range enginetest.Observations(rep, "technology") {
		tech[o.Subject+" "+o.Value] = o.Data["category"] + "/" + o.Data["status"] + "/" + o.Data["distro"]
	}
	for k, v := range map[string]string{
		"nginx 1.31.10":             "server/current/",
		"Apache HTTP Server 2.4.29": "server/outdated/Ubuntu",
		"OpenSSL 1.1.1":             "library/unknown/Ubuntu",
		"WordPress 6.8.2":           "cms/outdated/",
		"Microsoft IIS 10.0":        "server/current/",
		"ASP.NET MVC 5.2":           "framework/current/",
	} {
		if tech[k] != v {
			t.Errorf("technology %s: %q, want %q (all: %v)", k, tech[k], v, tech)
		}
	}
}

// TestApacheModules checks the modules and runtimes Apache lists in its
// Server header: OpenSSL, Perl (with its "v" prefix), and Python.
func TestApacheModules(t *testing.T) {
	db, err := versions.Parse([]byte(`{"format": 1, "products": {
		"apache_httpd": {"latest": "2.4.71", "lines": {"2.4": {"latest": "2.4.71"}}},
		"openssl": {"latest": "4.1.1", "lines": {"4.1": {"latest": "4.1.1"}, "4.0": {"latest": "4.0.4"}, "3.5": {"latest": "3.5.10"}}},
		"python": {"latest": "3.15.2", "lines": {"3.15": {"latest": "3.15.2"}, "3.14": {"latest": "3.14.10"}, "3.13": {"latest": "3.13.18"}}},
		"perl": {"latest": "5.44.0", "lines": {"5.44": {"latest": "5.44.0"}, "5.42": {"latest": "5.42.3"}}}
	}}`), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0 mod_wsgi/4.6.8 Python/3.8")
		fmt.Fprint(w, `<a href="/current">c</a> <a href="/rhel">r</a> <a href="/patch">p</a>`)
	})
	mux.HandleFunc("/current", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.71 (Unix) OpenSSL/3.5.10 Python/3.14.10")
	})
	mux.HandleFunc("/rhel", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.71 OpenSSL/1.0.2k-fips")
	})
	mux.HandleFunc("/patch", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.71 OpenSSL/3.5.4 Perl/v5.42.0")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Versions: db},
		recon.Root{}, discovery.Crawl{MaxPages: 10}, software.Outdated{})

	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.Key] = f.RuleID + "/" + f.Confidence.String()
	}
	want := map[string]string{
		"apache_httpd@2.4.41": "software.outdated/firm",
		"openssl@1.1.1d":      "software.unsupported/firm",
		"perl@5.30.0":         "software.unsupported/firm",
		"python@3.8":          "software.unsupported/firm",
		"openssl@1.0.2k-fips": "software.unsupported/tentative", // a vendor build: fixes may be backported
		"openssl@3.5.4":       "software.outdated/firm",
		"perl@5.42.0":         "software.outdated/firm",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("findings:\n got %v\nwant %v", got, want)
	}
}

// TestApplications: applications that state their versions (Jenkins LTS and
// weekly, Kibana, Jira, Confluence), each judged by its own data.
func TestApplications(t *testing.T) {
	db, err := versions.Parse([]byte(`{"format": 1, "products": {
		"jenkins": {"latest": "2.580.3", "lines": {"2.580": {"latest": "2.580.3"}}},
		"jenkins_weekly": {"latest": "2.594", "older": "outdated"},
		"kibana": {"latest": "9.5.7", "lines": {"9.5": {"latest": "9.5.7"}, "8.19": {"latest": "8.19.26"}}},
		"jira": {"latest": "11.3.15", "lines": {"11.3": {"latest": "11.3.15"}, "10.7": {"latest": "10.7.4"}}},
		"confluence": {"latest": "11.0.1", "lines": {"11.0": {"latest": "11.0.1"}, "10.2": {"latest": "10.2.23"}}}
	}}`), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]func(w http.ResponseWriter){
		"/lts":        func(w http.ResponseWriter) { w.Header().Set("X-Jenkins", "2.580.1") },
		"/lts-old":    func(w http.ResponseWriter) { w.Header().Set("X-Jenkins", "2.555.3") },
		"/weekly":     func(w http.ResponseWriter) { w.Header().Set("X-Jenkins", "2.590") },
		"/weekly-now": func(w http.ResponseWriter) { w.Header().Set("X-Jenkins", "2.594") },
		"/kibana":     func(w http.ResponseWriter) { w.Header().Set("Kbn-Version", "8.19.20") },
		"/kibana-eol": func(w http.ResponseWriter) { w.Header().Set("Kbn-Version", "8.18.8") },
		"/jira": func(w http.ResponseWriter) {
			fmt.Fprint(w, `<meta name="application-name" content="JIRA"><meta name="ajs-version-number" content="9.12.2">`)
		},
		"/wiki/": func(w http.ResponseWriter) {
			fmt.Fprint(w, `<meta name="confluence-request-time" content="1"><meta name="ajs-version-number" content="10.2.23">`)
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			for p := range pages {
				fmt.Fprintf(w, `<a href="%s">x</a>`, p)
			}
			return
		}
		if f, ok := pages[r.URL.Path]; ok {
			f(w)
			fmt.Fprint(w, "<p>app</p>")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Versions: db},
		recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, software.Outdated{})
	got := map[string]string{}
	for _, o := range rep.Observations {
		if o.Kind == "technology" {
			got[o.Subject+" "+o.Value] = o.Data["status"]
		}
	}
	for k, want := range map[string]string{
		"Jenkins 2.580.1":    "outdated",
		"Jenkins 2.555.3":    "unsupported",
		"Jenkins 2.590":      "outdated",
		"Jenkins 2.594":      "current",
		"Kibana 8.19.20":     "outdated",
		"Kibana 8.18.8":      "unsupported",
		"Jira 9.12.2":        "unsupported",
		"Confluence 10.2.23": "current",
	} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q (all: %v)", k, got[k], want, got)
		}
	}
}

// Findings and observations say when a line's support ends, and a scan with
// old data says so.
func TestEndOfLife(t *testing.T) {
	for asOf, noted := range map[string]bool{"2020-01-01": true, time.Now().UTC().Format(time.DateOnly): false} {
		db, err := versions.Parse([]byte(`{"format": 1, "as_of": "`+asOf+`", "products": {
			"php": {"latest": "8.6.0", "lines": {"8.6": {"latest": "8.6.0"}, "8.5": {"latest": "8.5.13", "eol": "2999-12-31"}, "7.4": {"latest": "7.4.33", "eol": "2022-11-28"}}}}}`), "fixture")
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", map[string]string{"/": "PHP/7.4.3"}[r.URL.Path])
			if r.URL.Path == "/new" {
				w.Header().Set("X-Powered-By", "PHP/8.5.13")
			}
			fmt.Fprint(w, `<a href="/new">n</a>`)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Versions: db}, recon.Root{}, discovery.Crawl{MaxPages: 5}, software.Outdated{})
		srv.Close()
		if len(rep.Findings) != 1 || rep.Findings[0].RuleID != "software.unsupported" || rep.Findings[0].Evidence.Data["end_of_life"] != "2022-11-28" {
			t.Errorf("findings: %+v", rep.Findings)
		}
		ends := map[string]string{}
		for _, o := range rep.Observations {
			if o.Kind == "technology" {
				ends[o.Value] = o.Data["end_of_life"]
			}
		}
		if ends["8.5.13"] != "2999-12-31" {
			t.Errorf("observed ends: %v", ends)
		}
		notes := ""
		for _, c := range rep.Checks {
			notes += strings.Join(c.Notes, " ")
		}
		if strings.Contains(notes, "days old") != noted {
			t.Errorf("data of %s: notes %q", asOf, notes)
		}
	}
}
