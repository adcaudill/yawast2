package discovery

import (
	"archive/zip"
	"bytes"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

const backupLayout = `<html><head><title>Example</title></head><body>
<nav><a href="/">Home</a> | <a href="/about">About</a></nav>
%s
<footer>Example Corp</footer></body></html>`

func zipBytes() []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	f, _ := zw.Create("index.php")
	_, _ = f.Write([]byte("<?php echo 1;"))
	_ = zw.Close()
	return b.Bytes()
}

func backupSite() *httptest.Server {
	page := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, backupLayout, body)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", page(`<a href="/app/index.php">App</a> <a href="/docs/guide.php">Docs</a>
<a href="/report.php">Report</a> <a href="/dyn.php">Dynamic</a>`))
	mux.HandleFunc("/about", page("<p>We make widgets.</p>"))
	mux.HandleFunc("/app/index.php", page("<p>Welcome to the app.</p>"))

	// Real backups.
	mux.HandleFunc("/app/index.php.bak", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, "<?php\n$db = new PDO('mysql:host=db', 'app', 'hunter2');\n")
	})
	mux.HandleFunc("/about.old", page("<p>We make widgets and gadgets (2017).</p>"))
	mux.HandleFunc("/app.zip", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(zipBytes()) })
	mux.HandleFunc("/backup.sql", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n")
	})

	// Soft 404: every path under /docs/ is 200 and echoes the path.
	mux.HandleFunc("/docs/guide.php", page("<p>Guide.</p>"))
	mux.HandleFunc("/docs/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, backupLayout, "<p>No page at "+html.EscapeString(r.URL.Path)+".</p>")
	})
	// An HTML page at an archive path.
	mux.HandleFunc("/site.zip", page("<p>Download our brochure.</p>"))
	// Copies executed as the page (Apache multiple extensions), including a
	// page with per-request content.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/report.php"):
			page("<p>Quarterly report.</p>")(w, r)
		case strings.HasPrefix(r.URL.Path, "/dyn.php"):
			page("<p>Generated at "+inject.Token(8)+"</p><input name=csrf value="+inject.Token(16)+">")(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	return httptest.NewServer(mux)
}

func TestBackups(t *testing.T) {
	t.Parallel()
	srv := backupSite()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Crawl{MaxPages: 20, MaxDepth: 2}, Backups{})

	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.Key] = f.RuleID
	}
	want := map[string]string{
		"/app/index.php.bak": ruleBackupSource,
		"/about.old":         ruleBackupCopy,
		"/app.zip":           ruleBackupArchive,
		"/backup.sql":        ruleBackupArchive,
	}
	for k, rule := range want {
		if got[k] != rule {
			t.Errorf("%s: got %q, want %q", k, got[k], rule)
		}
	}
	for k, rule := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s on %s", rule, k)
		}
	}
	for _, f := range enginetest.Find(rep, ruleBackupSource) {
		if f.Evidence.Data["marker"] != "<?php" || !strings.HasSuffix(f.Evidence.Data["original"], "/app/index.php") {
			t.Errorf("source evidence: %v", f.Evidence.Data)
		}
	}
	for _, f := range enginetest.Find(rep, ruleBackupArchive) {
		if f.Key == "/app.zip" && (f.Evidence.Data["format"] != "zip" || f.Evidence.Response.Body != "") {
			t.Errorf("archive evidence: %v, body %q", f.Evidence.Data, f.Evidence.Response.Body)
		}
	}
}

func TestSignature(t *testing.T) {
	t.Parallel()
	tar := make([]byte, 512)
	copy(tar[257:], "ustar")
	for want, b := range map[string][]byte{
		"zip": zipBytes(), "gzip": {0x1f, 0x8b, 8}, "rar": []byte("Rar!\x1a\x07\x00"), "7z": []byte("7z\xbc\xaf\x27\x1c"),
		"vim-swap": []byte("b0VIM 8.2"), "tar": tar, "": []byte("<html>"),
	} {
		if got := signature(b); got != want {
			t.Errorf("signature = %q, want %q", got, want)
		}
	}
}
