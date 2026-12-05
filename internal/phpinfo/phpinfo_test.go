package phpinfo

import (
	"os"
	"strings"
	"testing"
)

func TestPHP8(t *testing.T) {
	b, err := os.ReadFile("testdata/php8.html")
	if err != nil {
		t.Fatal(err)
	}
	if !Is(b) {
		t.Fatal("not recognized")
	}
	got := Details(b)
	want := map[string]string{ //nolint:gosec // variable names, not credentials
		"php_version": "8.2.12", "system": "Linux web-7f9c 6.1.0-13-amd64 #1 SMP x86_64", "server_api": "FPM/FastCGI",
		"loaded_config": "/usr/local/etc/php/php.ini", "allow_url_include": "Off",
		"disable_functions": "exec,passthru,shell_exec,system", "display_errors": "On",
		"document_root": "/var/www/html/public", "server_addr": "10.0.3.17", "env_secrets": "DB_PASSWORD, STRIPE_API_KEY",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, v := range got {
		if strings.Contains(v, "s3cr3t") || strings.Contains(v, "sk_live") {
			t.Errorf("secret value copied: %q", v)
		}
	}
}

func TestPHP5(t *testing.T) {
	b, err := os.ReadFile("testdata/php5.html")
	if err != nil {
		t.Fatal(err)
	}
	got := Details(b)
	if !Is(b) || got["php_version"] != "5.0.4" || !strings.HasPrefix(got["system"], "Linux opus53") || got["disable_functions"] != "no value" ||
		got["document_root"] == "" {
		t.Errorf("%v", got)
	}
}

func TestNotPHPInfo(t *testing.T) {
	for _, body := range []string{
		`<html><body><h1>Upgrading to PHP Version 8.3</h1><p>Our servers now run PHP Version 8.3.</p></body></html>`,
		`<html><head><title>Docs: the phpinfo() function</title></head><body>Call phpinfo() to ...</body></html>`,
	} {
		if Is([]byte(body)) {
			t.Errorf("recognized: %s", body)
		}
	}
}

func TestLikelyPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/phpinfo.php": true, "/dev/info.php": true, "/php_info.php": true, "/tools/phpinfo2.php": true, "/i.php": true,
		"/test.php": true, "/debug/phpinfo/": true, "/index.php": false, "/information.php": false, "/contact.php": false,
	} {
		if LikelyPath(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}
