package versions

import (
	"strings"
	"testing"
	"time"
)

const fixture = `{"format": 1, "as_of": "2026-12-20", "products": {
	"apache_httpd": {"latest": "2.4.71", "lines": {"2.4": {"latest": "2.4.71"}, "2.2": {"latest": "2.2.34", "eol": "2017-07-11"}, "1.3": {"latest": "1.3.42", "eol": "2010-02-03"}}},
	"nginx": {"latest": "1.31.10", "lines": {"1.31": {"latest": "1.31.10"}, "1.30": {"latest": "1.30.8"}, "1.29": {"latest": "1.29.8", "eol": "2026-05-13"}}},
	"wordpress": {"latest": "7.2", "older": "outdated", "lines": {"7.2": {"latest": "7.2"}, "7.1": {"latest": "7.1.5"}, "4.6": {"latest": "4.6.30", "eol": "2025-07-01"}}},
	"openssh": {"latest": "10.6", "older": "outdated"},
	"aiohttp": {"latest": "3.14.5"},
	"apache_ofbiz": {"latest": "24.09.09"},
	"php": {"latest": "8.6.0", "lines": {"8.6": {"latest": "8.6.0"}, "8.5": {"latest": "8.5.13", "eol": "2029-12-31"}, "8.2": {"latest": "8.2.37", "eol": "2026-12-31"}, "7.4": {"latest": "7.4.33", "eol": "2022-11-28"}}},
	"openssl": {"latest": "4.1.1", "lines": {"4.1": {"latest": "4.1.1"}, "1.1.1": {"latest": "1.1.1", "eol": "2023-09-11"}, "1.0.2": {"latest": "1.0.2", "eol": "2019-12-31"}}},
	"apache_tomcat": {"latest": "11.0.29", "lines": {"11.0": {"latest": "11.0.29"}, "9.0": {"latest": "9.0.124", "eol": "2027-03-31"}, "8.5": {"latest": "8.5.100", "eol": "2024-03-31"}, "7": {"latest": "7.0.109", "eol": "2021-03-31"}}},
	"iis": {"latest": "10.0", "lines": {"10.0": {"latest": "10.0", "eol": "2034-11-14"}, "8.5": {"latest": "8.5", "eol": "2023-10-10"}}},
	"jira": {"latest": "12.0.0", "lines": {"12.0": {"latest": "12.0.0"}, "3.9": {"latest": "3.9.3", "eol": "unknown"}}},
	"unlisted": {"latest": "3.1.0", "lines": {"3.1": {"latest": "3.1.0"}, "3.0": {}}}
}}`

func at(t *testing.T, day string) *DB {
	t.Helper()
	db, err := Parse([]byte(fixture), "test")
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	db.now = func() time.Time { return now.Add(12 * time.Hour) }
	return db
}

func TestCheck(t *testing.T) {
	db := at(t, "2026-12-23")
	tests := []struct {
		product, version string
		want             Status
		latest, eol      string
	}{
		{"apache_httpd", "2.4.71", Current, "2.4.71", ""},
		{"apache_httpd", "2.4.29", Outdated, "2.4.71", ""},
		{"apache_httpd", "2.2.34", Unsupported, "2.4.71", "2017-07-11"},
		{"apache_httpd", "2.0.65", Unsupported, "2.4.71", ""}, // a line the data doesn't list
		{"apache_httpd", "2.4.99", Unknown, "2.4.71", ""},     // newer than the data
		{"nginx", "1.31.2", Outdated, "1.31.10", ""},
		{"nginx", "1.30.8", Current, "1.30.8", ""}, // both maintained lines are judged by their own
		{"nginx", "1.30.1", Outdated, "1.30.8", ""},
		{"nginx", "1.29.8", Unsupported, "1.31.10", "2026-05-13"},
		{"php", "8.5.13", Current, "8.5.13", "2029-12-31"},
		{"php", "8.5.1", Outdated, "8.5.13", "2029-12-31"},
		{"php", "7.4.33", Unsupported, "8.6.0", "2022-11-28"},
		{"apache_tomcat", "9.0.31", Outdated, "9.0.124", "2027-03-31"},
		{"apache_tomcat", "7.0.52", Unsupported, "11.0.29", "2021-03-31"}, // a line named by its major version
		{"openssl", "1.1.1d", Unsupported, "4.1.1", "2023-09-11"},         // and by three parts
		{"openssl", "1.0.2k-fips", Unsupported, "4.1.1", "2019-12-31"},
		{"iis", "10.0", Current, "10.0", "2034-11-14"},
		{"iis", "8.5", Unsupported, "10.0", "2023-10-10"},
		{"jira", "3.9.1", Unsupported, "12.0.0", EOLUnknown},
		{"unlisted", "3.0.4", Unknown, "3.1.0", ""}, // the line's newest release isn't known

		// Older releases that may still get fixes are behind, until their
		// line ends.
		{"wordpress", "7.1.5", Outdated, "7.2", ""},
		{"wordpress", "7.1", Outdated, "7.2", ""},
		{"wordpress", "7.2", Current, "7.2", ""},
		{"wordpress", "4.6.2", Unsupported, "7.2", "2025-07-01"},
		{"openssh", "9.3", Outdated, "10.6", ""},
		{"openssh", "10.6", Current, "10.6", ""},
		// A project that maintains only its newest release.
		{"aiohttp", "3.14.1", Outdated, "3.14.5", ""},
		{"aiohttp", "3.9.1", Unsupported, "3.14.5", ""},
		{"apache_ofbiz", "24.09.01", Outdated, "24.09.09", ""},
		{"apache_ofbiz", "24.09", Unknown, "24.09.09", ""},
		{"apache_ofbiz", "18.12", Unsupported, "24.09.09", ""},

		// Banners that hide part of the version (ServerTokens Minor, Major)
		// say something only of lines that ended.
		{"apache_httpd", "2.4", Unknown, "2.4.71", ""},
		{"apache_httpd", "2", Unknown, "2.4.71", ""},
		{"apache_httpd", "2.2", Unsupported, "2.4.71", "2017-07-11"},
		{"apache_httpd", "1", Unsupported, "2.4.71", ""},
		{"apache_tomcat", "8", Unsupported, "11.0.29", ""},
		{"php", "8", Unknown, "8.6.0", ""},
		{"aiohttp", "3", Unknown, "3.14.5", ""},
		{"varnish", "6.0", Unknown, "", ""},
		{"php", "garbage", Unknown, "", ""},
	}
	for _, tt := range tests {
		got := db.Check(tt.product, tt.version)
		if got.Status != tt.want || got.Latest != tt.latest || got.EOL != tt.eol {
			t.Errorf("%s %s: got %s (latest %q, end %q, %s), want %s (latest %q, end %q)",
				tt.product, tt.version, got.Status, got.Latest, got.EOL, got.Reason, tt.want, tt.latest, tt.eol)
		}
	}
	if r := db.Check("php", "8.5.1").Reason; !strings.Contains(r, "8.5.13") || !strings.Contains(r, "ends on 2029-12-31") {
		t.Errorf("reason: %s", r)
	}
	if r := db.Check("php", "7.4.1").Reason; !strings.Contains(r, "ended on 2022-11-28") {
		t.Errorf("reason: %s", r)
	}
}

// A line ends when its day has passed, whatever the data's age: a yawast
// built before then knows.
func TestEndOfLifeByDate(t *testing.T) {
	for day, want := range map[string]Status{"2026-12-30": Current, "2026-12-31": Current, "2027-01-01": Unsupported} {
		if got := at(t, day).Check("php", "8.2.37"); got.Status != want {
			t.Errorf("PHP 8.2.37 on %s: %s (%s), want %s", day, got.Status, got.Reason, want)
		}
	}
	if age := at(t, "2026-12-30").Age(); age < 10*24*time.Hour || age > 11*24*time.Hour {
		t.Errorf("age %s", age)
	}
}

func TestParse(t *testing.T) {
	for name, tt := range map[string]struct{ data, want string }{
		"no products":    {`{"format": 1, "products": {}}`, "no products"},
		"another format": {`{"format": 9, "products": {"x": {"latest": "1"}}}`, "format 9"},
		"the old format": {`{"software": {"php": {"latest": "8.6.0"}}}`, "current_versions"},
		"no latest":      {`{"format": 1, "products": {"x": {}}}`, "x has no valid latest"},
		"a bad line":     {`{"format": 1, "products": {"x": {"latest": "1", "lines": {"v1": {}}}}}`, `line "v1"`},
		"a bad end":      {`{"format": 1, "products": {"x": {"latest": "1", "lines": {"1": {"eol": "soon"}}}}}`, `"soon"`},
		"a bad judgment": {`{"format": 1, "products": {"x": {"latest": "1", "older": "fine"}}}`, `"fine"`},
		"not JSON":       {`<html>`, "invalid character"},
	} {
		if _, err := Parse([]byte(tt.data), "x"); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"2.4.29": "2.4.29", "7.4.3-1ubuntu4": "7.4.3", "v1.2": "1.2", "1.0.2g": "1.0.2", "10": "10",
	} {
		v, ok := ParseVersion(in)
		if !ok || v.String() != want {
			t.Errorf("%q: got %v %v, want %s", in, v, ok, want)
		}
	}
	if _, ok := ParseVersion("abc"); ok {
		t.Error("abc should not parse")
	}
	if n := Numbers("24.09.09-rc1"); n != "24.09.09" {
		t.Errorf("Numbers: %q", n)
	}
}

// TestEmbedded holds the embedded data to verdicts that new releases can't
// change. update-versions.yml runs it on new data before merging it: a
// failure means a source's mistake, or that a line in it has since ended.
func TestEmbedded(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if db.Source.Origin != "embedded" || !strings.Contains(db.Source.Version, "sha256:") || db.asOf.IsZero() {
		t.Errorf("source: %+v", db.Source)
	}
	for id, want := range map[string]Status{
		"apache_httpd@2.4.41": Outdated, "apache_httpd@2.2.34": Unsupported, "nginx@1.14.0": Unsupported,
		"php@5.6.40": Unsupported, "php@8.4.1": Outdated, "apache_tomcat@8.5.32": Unsupported,
		"openssl@1.1.1d": Unsupported, "perl@5.30.0": Unsupported, "python@3.8": Unsupported,
		"wordpress@4.9.8": Outdated, "wordpress@4.5.1": Unsupported, "iis@10.0": Current, "iis@7.5": Unsupported,
		"aspnet@4.0.30319": Current, "aspnet@2.0.50727": Unsupported, "aspnet_mvc@5.2": Current,
		"jenkins@2.440.1": Unsupported, "jenkins_weekly@2.500": Outdated, "jetty@9.4.37": Unsupported,
		"kibana@7.10.0": Unsupported, "jira@8.0.0": Unsupported, "confluence@7.4.0": Unsupported,
		"grafana@9.0.0": Unsupported, "apache_airflow@2.5.0": Unsupported, "apache_spark@3.1.1": Unsupported,
		"nexus_repository@3.29.0-02": Unsupported, "openssh@8.9": Outdated, "dropbear@2020.81": Outdated,
		"aiohttp@3.8.0": Unsupported, "apache_druid@0.17.0": Unsupported, "apache_hugegraph@1.0.0": Unsupported,
		"apache_ofbiz@18.12.10": Unsupported, "apache_superset@2.0.0": Unsupported,
	} {
		p, v, _ := strings.Cut(id, "@")
		if got := db.Check(p, v); got.Status != want {
			t.Errorf("%s: %s (%s), want %s", id, got.Status, got.Reason, want)
		}
	}
}
