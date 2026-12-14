package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestConfigProbes: each new probe matches its file as test/labs/config-files
// serves it, and nothing in an HTML soft-404 page; test-cgi matches its
// output, not its source.
func TestConfigProbes(t *testing.T) {
	probes, err := loadProbes()
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]probe{}
	for _, p := range probes {
		byPath[p.Path] = p
	}
	site := filepath.Join("..", "..", "test", "labs", "config-files", "site")
	for path, file := range map[string]string{
		"/terraform.tfstate": "terraform.tfstate", "/.terraform/terraform.tfstate": ".terraform/terraform.tfstate",
		"/WEB-INF/web.xml": "WEB-INF/web.xml", "/.idea/workspace.xml": ".idea/workspace.xml",
		"/.idea/dataSources.xml": ".idea/dataSources.xml", "/.htaccess": ".htaccess", "/web.config": "web.config",
		"/appsettings.json": "appsettings.json", "/phpunit.xml.dist": "phpunit.xml.dist",
		"/application.properties": "application.properties", "/docker-compose.yml": "docker-compose.yml",
		"/.gitlab-ci.yml": ".gitlab-ci.yml", "/config/database.yml": "config/database.yml",
	} {
		p, ok := byPath[path]
		if !ok {
			t.Errorf("no probe for %s", path)
			continue
		}
		b, err := os.ReadFile(filepath.Join(site, file)) //nolint:gosec // the lab's own files, from a fixed list
		if err != nil {
			t.Fatal(err)
		}
		if !p.re.Match(b) {
			t.Errorf("%s doesn't match its file", path)
		}
	}
	soft404 := `<!DOCTYPE html><html><head><title>Not found</title></head><body><h1>Page not found</h1>` +
		`<p>services: we couldn't find /terraform.tfstate or /.htaccess; Require all pages to exist.</p></body></html>`
	for _, p := range probes {
		if strings.HasPrefix(p.Rule, "http.files.") && p.NotHTML && p.re.MatchString(soft404) && !strings.Contains(p.Path, "crossdomain") {
			t.Errorf("%s matches a soft-404 page", p.Path)
		}
	}
	cgi := byPath["/cgi-bin/test-cgi"]
	source := "echo CGI/1.0 test script report:\necho\necho SERVER_SOFTWARE = $SERVER_SOFTWARE\n"
	output := "CGI/1.0 test script report:\n\nargc is 0. argv is .\n\nSERVER_SOFTWARE = Apache/2.4.71 (Unix)\n"
	if cgi.re.MatchString(source) || !cgi.re.MatchString(output) {
		t.Errorf("test-cgi: source %v, output %v", cgi.re.MatchString(source), cgi.re.MatchString(output))
	}
}
