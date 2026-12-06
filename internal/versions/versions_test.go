package versions

import (
	"testing"
)

const fixture = `{"software": {
	"apache_httpd": {"latest": "2.4.71"},
	"nginx": {"latest": "1.31.10"},
	"wordpress": {"latest": "7.1.5"},
	"php": {"latest": "8.6.0", "8.6": "8.6.0", "8.5": "8.5.13", "8.4": "8.4.28"},
	"apache_tomcat": {"latest": "11.0.29", "11.0": "11.0.29", "10.1": "10.1.62", "10.0": "10.1.62", "9.0": "9.0.124"},
	"iis": {"latest": "10.0", "8.5": "8.5", "10.0": "10.0"},
	"aspnet": {"latest": "4.0.30319", "4.0": "4.0.30319"}
}}`

func TestCheck(t *testing.T) {
	db, err := Parse([]byte(fixture), "test")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		product, version string
		want             Status
		latest           string
	}{
		{"apache_httpd", "2.4.71", Current, "2.4.71"},
		{"apache_httpd", "2.4.29", Outdated, "2.4.71"},
		{"apache_httpd", "2.2.34", Unsupported, "2.4.71"},
		{"apache_httpd", "2.4.99", Unknown, "2.4.71"}, // newer than the data
		{"nginx", "1.31.2", Outdated, "1.31.10"},
		{"nginx", "1.30.1", Unknown, "1.31.10"}, // stable line: patch unknown
		{"nginx", "1.14.0", Unsupported, "1.31.10"},
		{"wordpress", "7.0.3", Outdated, "7.1.5"}, // older branches get backports
		{"php", "8.4.28", Current, "8.4.28"},
		{"php", "8.4.1", Outdated, "8.4.28"},
		{"php", "7.4.33", Unsupported, "8.6.0"}, // line not listed
		{"php", "5.0.4", Unsupported, "8.6.0"},
		{"apache_tomcat", "9.0.31", Outdated, "9.0.124"},
		{"apache_tomcat", "10.0.27", Unsupported, "10.1.62"}, // mapped to another line
		{"apache_tomcat", "8.5.32", Unsupported, "11.0.29"},
		{"iis", "8.5", Current, "8.5"},
		{"iis", "7.5", Unsupported, "10.0"},
		{"aspnet", "4.0.30319", Current, "4.0.30319"},
		{"aspnet", "2.0.50727", Unsupported, "4.0.30319"},
		// Banners that hide the patch (ServerTokens Minor, Major): only an
		// end-of-life line can be judged.
		{"apache_httpd", "2.4", Unknown, "2.4.71"},
		{"apache_httpd", "2", Unknown, "2.4.71"},
		{"apache_httpd", "2.2", Unsupported, "2.4.71"},
		{"apache_httpd", "1", Unsupported, "2.4.71"},
		{"apache_tomcat", "9.0", Unknown, "9.0.124"},
		{"apache_tomcat", "10", Unknown, "11.0.29"},
		{"apache_tomcat", "8", Unsupported, "11.0.29"},
		{"php", "8", Unknown, "8.6.0"},
		{"iis", "10.0", Current, "10.0"},
		{"varnish", "6.0", Unknown, ""},
		{"php", "garbage", Unknown, ""},
	}
	for _, tt := range tests {
		got := db.Check(tt.product, tt.version)
		if got.Status != tt.want || got.Latest != tt.latest {
			t.Errorf("%s %s: got %s (latest %q, %s), want %s (latest %q)",
				tt.product, tt.version, got.Status, got.Latest, got.Reason, tt.want, tt.latest)
		}
	}
}

// With both nginx lines listed (the current data format), the stable line
// is checked for missing patches and older lines are unsupported.
func TestCheckNginxLines(t *testing.T) {
	db, err := Parse([]byte(`{"software": {"nginx": {"latest": "1.31.10", "1.31": "1.31.10", "1.30": "1.30.8"}}}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]Status{
		"1.30.8": Current, "1.30.1": Outdated, "1.31.2": Outdated, "1.28.3": Unsupported, "1.14.0": Unsupported,
	} {
		if got := db.Check("nginx", v); got.Status != want {
			t.Errorf("nginx %s: got %s (%s), want %s", v, got.Status, got.Reason, want)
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
}

func TestEmbedded(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if db.Source.Origin != "embedded" || db.Source.Version == "" {
		t.Errorf("source: %+v", db.Source)
	}
	for _, p := range []string{"apache_httpd", "nginx", "php", "iis", "aspnet", "aspnet_mvc", "apache_tomcat", "wordpress"} {
		if _, ok := db.software[p]; !ok {
			t.Errorf("embedded data missing %s", p)
		}
	}
	if _, err := Parse([]byte(`{"software": {}}`), "x"); err == nil {
		t.Error("empty data should be rejected")
	}
}
