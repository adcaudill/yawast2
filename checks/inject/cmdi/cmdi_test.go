package cmdi_test

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/xenon"

	"github.com/adcaudill/yawast2/checks/inject/cmdi"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func point(t *testing.T, base, method, path, name, value string) inject.Point {
	u, err := url.Parse(base + path)
	if err != nil {
		t.Fatal(err)
	}
	p := inject.Point{Method: method, URL: u, Name: name, Value: value, Location: inject.LocQuery}
	if method == "POST" {
		p.Location = inject.LocForm
		p.Body = url.Values{name: {value}}
	}
	return p
}

func newApp() *httptest.Server {
	mux := http.NewServeMux()
	// Reflects input verbatim, including shell syntax: must not be reported.
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<pre>ping %s</pre>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/reflect-escaped", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<pre>ping %s</pre>", html.EscapeString(r.URL.Query().Get("q")))
	})
	// Strips shell characters and echoes the rest: a sanitizer, not a
	// shell; must not be reported.
	mux.HandleFunc("/strip", func(w http.ResponseWriter, r *http.Request) {
		q := strings.Map(func(c rune) rune {
			if strings.ContainsRune(";|&$()`'\"^\n", c) {
				return -1
			}
			return c
		}, r.URL.Query().Get("q"))
		fmt.Fprintf(w, "<p>No results for %s</p>", html.EscapeString(q))
	})
	// Windows cmd.exe: "&echo a^b" prints ab.
	mux.HandleFunc("/win", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		out := "Pinging " + q
		if _, cmd, ok := strings.Cut(q, "&echo "); ok {
			out += "\r\n" + strings.ReplaceAll(cmd, "^", "")
		}
		fmt.Fprint(w, out)
	})
	return httptest.NewServer(mux)
}

func TestCommandInjection(t *testing.T) {
	x := httptest.NewServer(xenon.New(xenon.Options{MaxSleep: 5 * time.Second}))
	defer x.Close()
	app := newApp()
	defer app.Close()

	seed := enginetest.Seed{Points: []inject.Point{
		point(t, x.URL, "POST", "/ping", "target", "127.0.0.1"),
		point(t, x.URL, "GET", "/lookup", "host", "example.com"),
		point(t, x.URL, "GET", "/safe/lookup", "host", "example.com"),
		point(t, app.URL, "GET", "/reflect", "q", "127.0.0.1"),
		point(t, app.URL, "GET", "/reflect-escaped", "q", "127.0.0.1"),
		point(t, app.URL, "GET", "/win", "q", "127.0.0.1"),
		point(t, app.URL, "GET", "/strip", "q", "127.0.0.1"),
		point(t, x.URL, "POST", "/safe/ping", "target", "127.0.0.1"),
	}}
	rep := enginetest.RunWith(t, x.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, cmdi.Check{})

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path] = f
	}
	want := map[string]string{"/ping": "output-based", "/lookup": "time-based", "/win": "output-based"}
	for path, tech := range want {
		f, ok := got[path]
		if !ok || f.Evidence.Data["technique"] != tech {
			t.Errorf("%s: got %v, want %s", path, f.Evidence.Data, tech)
		}
	}
	if got["/win"].Evidence.Data["shell"] != "windows" {
		t.Errorf("/win shell = %q", got["/win"].Evidence.Data["shell"])
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("false positive: %s %v", path, got[path].Evidence.Data)
		}
	}
}

func TestSafeLevelSkipsTimeAndPOST(t *testing.T) {
	x := httptest.NewServer(xenon.New(xenon.Options{}))
	defer x.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, x.URL, "POST", "/ping", "target", "127.0.0.1"),
		point(t, x.URL, "GET", "/lookup", "host", "example.com"),
	}}
	start := time.Now()
	rep := enginetest.Run(t, x.URL+"/", engine.Safe, seed, cmdi.Check{})
	if len(rep.Findings) != 0 {
		t.Errorf("safe level: %d findings", len(rep.Findings))
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("safe level sent time-based payloads (took %v)", time.Since(start))
	}
}

// TestShellsByStack: on an identified Unix stack, Windows payloads are not
// sent (and with --stack off they are).
func TestShellsByStack(t *testing.T) {
	var windowsPayloads, total atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		total.Add(1)
		if strings.Contains(r.URL.RawQuery, "%5E") || strings.Contains(r.URL.RawQuery, "ping+-n") {
			windowsPayloads.Add(1)
		}
		fmt.Fprint(w, "<p>ok</p>")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{point(t, srv.URL, "GET", "/q", "q", "1")}}
	for _, c := range []struct {
		settings engine.Settings
		windows  bool
	}{
		{engine.Settings{TimeDelay: time.Second, Assume: []string{"linux"}}, false},
		{engine.Settings{TimeDelay: time.Second, Assume: []string{"linux"}, Stack: "off"}, true},
	} {
		windowsPayloads.Store(0)
		total.Store(0)
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, c.settings, seed, cmdi.Check{})
		if (windowsPayloads.Load() > 0) != c.windows || total.Load() == 0 {
			t.Errorf("stack %q: %d Windows payloads of %d", c.settings.Stack, windowsPayloads.Load(), total.Load())
		}
		var notes []string
		for _, r := range rep.Checks {
			notes = append(notes, r.Notes...)
		}
		if !c.windows && !strings.Contains(strings.Join(notes, " "), "skipped Windows shell payloads") {
			t.Errorf("notes: %v", notes)
		}
	}
}

// TestOpenPipe: a file name opened by Ruby's Kernel#open (Net::FTP's
// getbinaryfile, CVE-2017-17405) runs a command when it starts with |, and
// shows its output; appended after the value it is only a file name.
func TestOpenPipe(t *testing.T) {
	echo := regexp.MustCompile(`^\|echo (\w+)\$\(\((\d+)\+(\d+)\)\)$`)
	mux := http.NewServeMux()
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if m := echo.FindStringSubmatch(f); m != nil {
			a, _ := strconv.Atoi(m[2])
			b, _ := strconv.Atoi(m[3])
			fmt.Fprintf(w, "%s%d\n", m[1], a+b)
			return
		}
		fmt.Fprint(w, "404 Not Found")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := point(t, srv.URL, "GET", "/download", "file", "lab.txt")
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{}, enginetest.Seed{Points: []inject.Point{p}}, cmdi.Check{})
	fs := enginetest.Find(rep, "inject.cmdi")
	if len(fs) != 1 || fs[0].Evidence.Data["separator"] != "open-pipe" || fs[0].Confidence != finding.ConfidenceCertain {
		t.Errorf("open pipe: %v", fs)
	}
}

// TestWholeCommand: a value that is the whole command, split into words and
// run without a shell (Java's Runtime.exec): its output shown, or only the
// time it takes, and read from a cookie whose "+" is a space.
func TestWholeCommand(t *testing.T) {
	run := func(cmd string) string {
		w := strings.Fields(cmd)
		switch {
		case len(w) == 4 && w[0] == "expr" && w[2] == "-":
			a, _ := strconv.Atoi(w[1])
			b, _ := strconv.Atoi(w[3])
			return strconv.Itoa(a - b)
		case len(w) == 2 && w[0] == "sleep":
			n, _ := strconv.Atoi(w[1])
			time.Sleep(time.Duration(min(n, 5)) * time.Second)
		}
		return ""
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/shown", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Output: "+run(strings.ReplaceAll(r.Header.Get("Tool"), "+", " ")))
	})
	mux.HandleFunc("/hidden", func(w http.ResponseWriter, r *http.Request) {
		run(r.URL.Query().Get("tool"))
		fmt.Fprint(w, "Done")
	})
	mux.HandleFunc("/named", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "No tool "+html.EscapeString(r.URL.Query().Get("tool")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	shown := point(t, srv.URL, "GET", "/shown", "Tool", "ls")
	shown.Location = inject.LocHeader
	seed := enginetest.Seed{Points: []inject.Point{shown, point(t, srv.URL, "GET", "/hidden", "tool", "ls"),
		point(t, srv.URL, "GET", "/named", "tool", "ls")}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second, Assume: []string{"linux"}}, seed, cmdi.Check{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, "inject.cmdi") {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"] + " " + f.Evidence.Data["separator"]
	}
	if len(got) != 2 || got["/shown"] != "output-based open-command" || got["/hidden"] != "time-based open-command" {
		t.Errorf("findings: %v", got)
	}
}

// TestArraySanitizerBypass: a service page that strips shell characters
// from a string, but passes an array's element whole (a sanitizer walking
// its input by index, as systeminformation's before 5.3.1, CVE-2021-21315):
// found by sending the parameter as name[], time-based. The same page
// refusing arrays isn't reported.
func TestArraySanitizerBypass(t *testing.T) {
	sleep := regexp.MustCompile(`sleep (\d+)`)
	mux := http.NewServeMux()
	handle := func(arrays bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			cmd := strings.Map(func(c rune) rune {
				if strings.ContainsRune("$;|&`()<>\n", c) {
					return -1
				}
				return c
			}, q.Get("name"))
			if arrays && len(q["name[]"]) > 0 {
				cmd = q["name[]"][0]
			}
			if m := sleep.FindStringSubmatch(cmd); m != nil && strings.ContainsAny(cmd, "$;|&`\n") {
				n, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(min(n, 5)) * time.Second)
			}
			fmt.Fprint(w, "<html><body>nginx: stopped</body></html>")
		}
	}
	mux.HandleFunc("/service", handle(true))
	mux.HandleFunc("/safe/service", handle(false))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "GET", "/service", "name", "nginx"),
		point(t, srv.URL, "GET", "/safe/service", "name", "nginx"),
	}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second, Assume: []string{"linux"}}, seed, cmdi.Check{})
	fs := enginetest.Find(rep, "inject.cmdi")
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/service") || fs[0].Evidence.Data["sent_as"] == "" {
		t.Errorf("findings: %+v", fs)
	}
}

// TestNoShell: a page whose shell command fails because the image has no
// shell is reported: firm where the error names the command line with
// the input in it (Node's exec error, as JSON), tentative where it only
// names the shell (Python's subprocess); a page that runs its command in
// a shell and shows nothing isn't.
func TestNoShell(t *testing.T) {
	for _, tt := range []struct {
		name string
		page func(host string) string
		want finding.Confidence
	}{
		{"node", func(host string) string {
			b, _ := json.Marshal(map[string]any{"error": "spawn /bin/sh ENOENT", "code": "ENOENT",
				"spawnargs": []string{"-c", "ping -c 1 " + host}, "cmd": "ping -c 1 " + host})
			return string(b)
		}, finding.ConfidenceFirm},
		{"python", func(string) string { return "<pre>error: [Errno 2] No such file or directory: '/bin/sh'</pre>" },
			finding.ConfidenceTentative},
		{"shell", func(string) string { return "<pre>PING 127.0.0.1: 1 packets</pre>" }, 0}, // 0: no finding
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, tt.page(r.URL.Query().Get("host")))
		}))
		seed := enginetest.Seed{Points: []inject.Point{point(t, srv.URL, "GET", "/ping", "host", "127.0.0.1")}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, seed, cmdi.Check{})
		srv.Close()
		var got finding.Confidence
		for _, f := range enginetest.Find(rep, "inject.cmdi.no-shell") {
			got = f.Confidence
		}
		if got != tt.want {
			t.Errorf("%s: confidence %v, want %v", tt.name, got, tt.want)
		}
	}
}
