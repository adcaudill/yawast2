package crlf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/crlf"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// splitHeader writes v into a header as a vulnerable server would: line
// breaks end the header, and the lines after them become headers of their
// own. (Go's server would turn them into spaces, so it is simulated.)
func splitHeader(w http.ResponseWriter, name, v string, breaks string) {
	lines := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(breaks, r) })
	if len(lines) == 0 {
		return
	}
	w.Header().Set(name, lines[0])
	for _, l := range lines[1:] {
		if k, val, ok := strings.Cut(l, ": "); ok {
			w.Header().Set(k, val)
		}
	}
}

func TestCRLF(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/lang?set=en">a</a> <a href="/lf?set=en">b</a> <a href="/safe?set=en">c</a> <a href="/page?q=x">d</a>`)
	})
	mux.HandleFunc("/lang", func(w http.ResponseWriter, r *http.Request) {
		splitHeader(w, "Content-Language", r.URL.Query().Get("set"), "\r\n")
	})
	// Splits only on a bare LF.
	mux.HandleFunc("/lf", func(w http.ResponseWriter, r *http.Request) {
		splitHeader(w, "Content-Language", strings.ReplaceAll(r.URL.Query().Get("set"), "\r", ""), "\n")
	})
	// Writes the value into a header, but Go turns line breaks into spaces.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Language", r.URL.Query().Get("set"))
	})
	// Not written into a header at all.
	mux.HandleFunc("/page", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "page") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, crlf.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"]
	}
	if got["/lang"] != "crlf" || got["/lf"] != "crlf" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}

// TestCookieInjection: a theme parameter written raw into Set-Cookie
// takes attributes; one written with url.QueryEscape only sets the value
// (on two pages: reported once); one written into no cookie, nothing.
func TestCookieInjection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/raw?theme=dark">a</a> <a href="/escaped?lang=en">b</a> <a href="/escaped2?lang=en">c</a> <a href="/none?q=x">d</a>`)
	})
	mux.HandleFunc("/raw", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "theme="+r.URL.Query().Get("theme")+"; Path=/; Secure; HttpOnly; SameSite=Lax")
		fmt.Fprint(w, "theme set")
	})
	escaped := func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: url.QueryEscape(r.URL.Query().Get("lang")), Path: "/",
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "language set")
	}
	mux.HandleFunc("/escaped", escaped)
	mux.HandleFunc("/escaped2", escaped)
	mux.HandleFunc("/none", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "page") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, crlf.Check{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.RuleID+" "+f.Location.Parameter+" "+f.Key)
	}
	sort.Strings(got)
	want := "inject.cookie.attribute theme theme|inject.cookie.reflected lang lang"
	if strings.Join(got, "|") != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// TestContentDisposition: a file name written raw into Content-Disposition
// takes parameters; one escaped as RFC 6266 says, or URL-encoded, doesn't.
func TestContentDisposition(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/raw?name=a.txt">a</a> <a href="/escaped?name=a.txt">b</a> <a href="/encoded?name=a.txt">c</a>`)
	})
	mux.HandleFunc("/raw", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="`+r.URL.Query().Get("name")+`"`)
	})
	mux.HandleFunc("/escaped", func(w http.ResponseWriter, r *http.Request) {
		n := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(r.URL.Query().Get("name"))
		w.Header().Set("Content-Disposition", `attachment; filename="`+n+`"`)
	})
	mux.HandleFunc("/encoded", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(r.URL.Query().Get("name")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, crlf.Check{})
	var got []string
	for _, f := range enginetest.Find(rep, "inject.content-disposition") {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got = append(got, u)
	}
	if fmt.Sprint(got) != "[/raw]" {
		t.Errorf("findings: %v (all: %v)", got, enginetest.RuleIDs(rep))
	}
}

// TestCRLFTruncationAndBareCR: a server that truncates characters to bytes
// and splits only at CR LF (Node.js before 4.3.0, CVE-2016-2216) is found
// with the CR LF order of the truncated characters; one that writes a bare
// CR into its header block as given (Puma before 4.3.3, CVE-2020-5247),
// which Go's client refuses to parse, is found from the block read raw
// (firm).
func TestCRLFTruncationAndBareCR(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/node?next=/home">a</a> <a href="/puma?next=/home">b</a>`)
	})
	mux.HandleFunc("/node", func(w http.ResponseWriter, r *http.Request) {
		// Line breaks as sent are dropped; characters are then cut to
		// their low byte, and the header ends at a CR LF.
		var b strings.Builder
		for _, c := range strings.NewReplacer("\r", "", "\n", "").Replace(r.URL.Query().Get("next")) {
			b.WriteByte(byte(c)) //nolint:gosec // the truncation is what is simulated
		}
		lines := strings.Split(b.String(), "\r\n")
		w.Header().Set("Location", lines[0])
		for _, l := range lines[1:] {
			if k, v, ok := strings.Cut(l, ": "); ok {
				w.Header().Set(k, v)
			}
		}
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/puma", func(w http.ResponseWriter, r *http.Request) {
		// A value's lines (at LF) are headers of the same name, as Rack's
		// convention has it; a CR is written as given.
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(buf, "HTTP/1.1 302 Found\r\n")
		for _, l := range strings.Split(r.URL.Query().Get("next"), "\n") {
			fmt.Fprintf(buf, "Location: %s\r\n", l)
		}
		fmt.Fprint(buf, "Content-Length: 0\r\nConnection: close\r\n\r\n")
		_ = buf.Flush()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, crlf.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"] + "/" + f.Confidence.String()
	}
	if got["/node"] != "unicode-truncation-crlf/certain" || got["/puma"] != "cr/firm" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
