package traversal_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/traversal"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" //nolint:gosec // a passwd file has no credentials

func TestTraversal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/view?file=a.txt">a</a> <a href="/strip?file=a.txt">b</a> <a href="/safe?file=a.txt">c</a>
<a href="/doc?id=1">d</a>`)
	})
	// Joins the name to its directory, as filepath.Join would.
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		if path.Join("/srv/files", r.URL.Query().Get("file")) == "/etc/passwd" {
			fmt.Fprint(w, passwd)
			return
		}
		fmt.Fprint(w, "file contents")
	})
	// Removes "../" once, which nested dots get through.
	mux.HandleFunc("/strip", func(w http.ResponseWriter, r *http.Request) {
		f := strings.ReplaceAll(r.URL.Query().Get("file"), "../", "")
		if path.Join("/srv/files", f) == "/etc/passwd" {
			fmt.Fprint(w, passwd)
			return
		}
		fmt.Fprint(w, "file contents")
	})
	// Keeps only the base name.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "contents of "+html.EscapeString(path.Base(r.URL.Query().Get("file"))))
	})
	// Always shows a passwd file (documentation): not a finding.
	mux.HandleFunc("/doc", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<pre>"+passwd+"</pre>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, traversal.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"]
	}
	if got["/view"] != "relative" || got["/strip"] != "nested-dots" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}

// javaResource resolves name under dir within a web application, as
// ServletContext.getResourceAsStream does: climbing above the root fails.
func javaResource(dir, name string) (string, bool) {
	var segs []string
	for _, s := range strings.Split(dir+"/"+name, "/") {
		switch s {
		case "", ".":
		case "..":
			if len(segs) == 0 {
				return "", false
			}
			segs = segs[:len(segs)-1]
		default:
			segs = append(segs, s)
		}
	}
	return "/" + strings.Join(segs, "/"), true
}

const webXML = `<?xml version="1.0"?><web-app version="6.0"><display-name>shop</display-name></web-app>`

func TestTraversalJava(t *testing.T) {
	serve := func(dir string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if p, ok := javaResource(dir, r.URL.Query().Get("f")); ok && p == "/WEB-INF/web.xml" {
				fmt.Fprint(w, webXML)
				return
			}
			fmt.Fprint(w, "file contents")
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/root?f=a.txt">a</a> <a href="/files?f=a.txt">b</a> <a href="/deep?f=a.txt">c</a>
<a href="/safe?f=a.txt">d</a>`)
	})
	mux.HandleFunc("/root", serve(""))
	mux.HandleFunc("/files", serve("/files"))
	mux.HandleFunc("/deep", serve("/static/docs/en"))
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "contents of "+html.EscapeString(path.Base(r.URL.Query().Get("f"))))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	run := func(assume []string) map[string]string {
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Assume: assume},
			recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, traversal.Check{})
		got := map[string]string{}
		for _, f := range rep.Findings {
			u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
			got[u] = f.Evidence.Data["technique"]
		}
		return got
	}
	got := run([]string{"language:java"})
	want := map[string]string{"/root": "java-root", "/files": "java-relative-1", "/deep": "java-relative-3"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Java site: got %v, want %v", got, want)
	}
	if got := run(nil); len(got) != 0 {
		t.Errorf("without Java: %v", got)
	}
}

// TestTraversalAllowedPage: an include whose allow list checks only what
// comes before a ? (phpMyAdmin 4.8.1's target=, CVE-2018-12613) is read
// with the allowed page kept, then ?/../.. ; a list that checks the whole
// value (4.8.2) refuses it.
func TestTraversalAllowedPage(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
			target := r.URL.Query().Get("target")
			if target == "" {
				fmt.Fprint(w, `<a href="/?target=db_sql.php">sql</a>`)
				return
			}
			page := target
			if vulnerable {
				page, _, _ = strings.Cut(target, "?")
			}
			if page != "db_sql.php" {
				fmt.Fprint(w, "<html>home</html>")
				return
			}
			if path.Clean("/var/www/html/"+target) == "/etc/passwd" || strings.HasSuffix(path.Clean("/x/"+strings.ReplaceAll(target, "?", "/")), "/etc/passwd") {
				fmt.Fprint(w, passwd)
				return
			}
			fmt.Fprint(w, "<html>SQL</html>")
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, traversal.Check{})
		srv.Close()
		got := len(enginetest.Find(rep, "inject.path-traversal")) == 1
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}

// disk is a file system: its files, and the directories new ones can be
// made in.
type disk struct {
	mu    sync.Mutex
	files map[string]string
}

func newDisk() *disk {
	return &disk{files: map[string]string{"/etc/passwd": passwd, "/proc/version": "Linux version 6.8.0-45-generic (build@host)\n",
		"/proc/uptime": "1.0 2.0\n", "/srv/files/a.txt": "file contents"}}
}

// create opens a file for writing, which empties it.
func (d *disk) create(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch dir := path.Dir(name); {
	case strings.HasPrefix(name, "/proc/"):
		return d.files[name] != ""
	case dir == "/tmp", dir == "/srv/files", dir == "/etc":
		d.files[name] = ""
		return true
	}
	return false
}

func (d *disk) read(name string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.files[name]
	return s, ok
}

// encodeAll writes everything but letters and digits as entities, as
// OWASP's encoders do.
func encodeAll(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '.' || (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "&#x%x;", r)
		}
	}
	return b.String()
}

// TestFileUses covers what an application does with a file a parameter
// names other than show it as it is, and that a scan harms none of them.
func TestFileUses(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		handle     func(d *disk, v string) string
	}{
		{"encoded", "inject.path-traversal", func(d *disk, v string) string {
			s, ok := d.read(path.Join("/srv/files", v))
			if !ok {
				return "Problem: " + encodeAll(v)
			}
			return "The beginning of " + encodeAll(v) + " is: " + encodeAll(s)
		}},
		{"exists", "inject.path-traversal.exists", func(d *disk, v string) string {
			if _, ok := d.read(path.Join("/srv/files", v)); ok {
				return "Access to " + encodeAll(v) + ": the file already exists."
			}
			return "Access to " + encodeAll(v) + ": the file doesn't exist yet."
		}},
		{"write", "inject.path-traversal.write", func(d *disk, v string) string {
			if d.create(path.Join("/srv/files", v)) {
				return "Now ready to write to " + encodeAll(v)
			}
			return ""
		}},
		{"write that says nothing", "", func(d *disk, v string) string {
			d.create(path.Join("/srv/files", v))
			return "Thanks"
		}},
		{"base name", "", func(d *disk, v string) string {
			if _, ok := d.read(path.Join("/srv/files", path.Base(v))); ok {
				return "exists"
			}
			return "doesn't exist"
		}},
		{"path shown in parts", "", func(_ *disk, v string) string {
			return "You are in: " + strings.Join(strings.Split(html.EscapeString(v), "/"), " > ")
		}},
		{"names filtered", "", func(_ *disk, v string) string {
			if strings.Contains(v, "proc/version") || strings.Contains(v, "etc/passwd") || strings.Contains(v, "/tmp/") {
				return "Blocked."
			}
			return "No such item."
		}},
	} {
		for _, field := range []string{"file", "item"} { // named as a file, and not
			t.Run(tc.name+"/"+field, func(t *testing.T) {
				d := newDisk()
				mux := http.NewServeMux()
				mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprintf(w, `<form action="/do" method="post"><input name=%q value="lamp"><input type="submit"></form>`, field)
				})
				mux.HandleFunc("POST /do", func(w http.ResponseWriter, r *http.Request) {
					fmt.Fprint(w, "<html><body><h1>Result</h1>\n<p>"+tc.handle(d, r.FormValue(field))+"</p></body></html>")
				})
				srv := httptest.NewServer(mux)
				defer srv.Close()
				rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, traversal.Check{})
				var got []string
				for _, f := range rep.Findings {
					got = append(got, f.RuleID)
				}
				if strings.Join(got, " ") != tc.want {
					t.Errorf("findings: %v, want %q", got, tc.want)
				}
				if s, _ := d.read("/etc/passwd"); s != passwd {
					t.Error("the scan emptied /etc/passwd")
				}
			})
		}
	}
}
