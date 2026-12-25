package sqli_test

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const mysqlErr = "You have an error in your SQL syntax; check the manual"

var boolRe = regexp.MustCompile(`^1 AND (\d+)=(\d+)$`)
var sleepRe = regexp.MustCompile(`SLEEP\((\d+)\)`)

// newApp serves one endpoint per behavior, all linked from the home page.
func newApp() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/item?id=1">a</a> <a href="/broken?q=x">b</a> <a href="/blind?id=1">c</a>
			<a href="/dynamic?id=1">d</a> <a href="/strict?id=1">e</a> <a href="/sleepy?id=1">f</a>
			<a href="/slow?id=1">g</a>
			<form method="post" action="/search"><input name="query" value="x"><input type="submit"></form>`)
	})
	// Error-based.
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, mysqlErr)
			return
		}
		fmt.Fprint(w, "item 1")
	})
	// Always shows an error: must not be reported.
	mux.HandleFunc("/broken", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, mysqlErr) })
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.PostFormValue("query"), "'") {
			fmt.Fprint(w, mysqlErr)
		}
	})
	// Boolean-based: numeric condition, no errors shown.
	mux.HandleFunc("/blind", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "1" {
			fmt.Fprint(w, "<p>Widget</p>\n<p>footer</p>")
			return
		}
		if m := boolRe.FindStringSubmatch(id); m != nil && m[1] == m[2] {
			fmt.Fprint(w, "<p>Widget</p>\n<p>footer</p>")
			return
		}
		fmt.Fprint(w, "<p>Not found</p>\n<p>footer</p>")
	})
	// Random content on every request: must not produce a boolean finding.
	mux.HandleFunc("/dynamic", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "<p>Widget</p>\n<p>Quote of the moment: %d</p>", time.Now().UnixNano())
	})
	// Rejects any non-numeric input identically: no boolean difference.
	mux.HandleFunc("/strict", func(w http.ResponseWriter, r *http.Request) {
		if _, err := strconv.Atoi(r.URL.Query().Get("id")); err != nil {
			http.Error(w, "bad id", 400)
			return
		}
		fmt.Fprint(w, "<p>Widget</p>")
	})
	// Time-based only.
	mux.HandleFunc("/sleepy", func(w http.ResponseWriter, r *http.Request) {
		if m := sleepRe.FindStringSubmatch(r.URL.Query().Get("id")); m != nil {
			n, _ := strconv.Atoi(m[1])
			time.Sleep(time.Duration(n) * time.Second)
		}
		fmt.Fprint(w, "ok")
	})
	// A WAF-style tarpit that delays anything mentioning SLEEP, regardless
	// of the requested duration: must not produce a time-based finding.
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToUpper(r.URL.RawQuery), "SLEEP") {
			time.Sleep(1100 * time.Millisecond)
		}
		fmt.Fprint(w, "ok")
	})
	return httptest.NewServer(mux)
}

func scan(t *testing.T, level engine.Intrusiveness) map[string]finding.Finding {
	srv := newApp()
	t.Cleanup(srv.Close)
	rep := enginetest.RunWith(t, srv.URL+"/", level, engine.Settings{TimeDelay: time.Second},
		recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, sqli.Check{})
	out := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		out[f.Location.Method+" "+f.Location.URL[len(srv.URL):]] = f
	}
	return out
}

func technique(f finding.Finding) string { return f.Evidence.Data["technique"] }

func TestSafeLevel(t *testing.T) {
	t.Parallel()
	got := scan(t, engine.Safe)
	if f, ok := got["GET /item?id=1"]; !ok || technique(f) != "error-based" || f.Confidence != finding.ConfidenceCertain {
		t.Errorf("error-based /item: %+v", f)
	}
	if f, ok := got["GET /blind?id=1"]; !ok || technique(f) != "boolean-based" {
		t.Errorf("boolean-based /blind: %+v", f)
	} else {
		// The evidence has all three exchanges: the false condition, the true
		// condition, and the original value, each with its request.
		ev := f.Evidence
		if len(ev.Diff) == 0 {
			t.Error("boolean-based /blind: no lines that differed in the evidence")
		}
		if !strings.HasPrefix(ev.Label, "False condition (") || len(ev.Related) != 2 ||
			!strings.HasPrefix(ev.Related[0].Label, "True condition (") || ev.Related[1].Label != "Original value" ||
			ev.Related[0].Request == nil || ev.Related[1].Response == nil || ev.Data["original_length"] == "" {
			t.Errorf("boolean-based evidence: %+v", ev)
		}
		if !strings.Contains(ev.Related[0].Request.URL, url.QueryEscape(ev.Data["true_payload"])) &&
			!strings.Contains(ev.Related[0].Request.URL, strings.ReplaceAll(url.QueryEscape(ev.Data["true_payload"]), "+", "%20")) {
			t.Errorf("true condition request: %s (payload %q)", ev.Related[0].Request.URL, ev.Data["true_payload"])
		}
	}
	for k := range got {
		if k != "GET /item?id=1" && k != "GET /blind?id=1" {
			t.Errorf("unexpected finding at safe level: %s (%s)", k, technique(got[k]))
		}
	}
}

func TestIntrusiveLevel(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("time-based probes")
	}
	got := scan(t, engine.Intrusive)
	want := map[string]string{
		"GET /item?id=1":   "error-based",
		"GET /blind?id=1":  "boolean-based",
		"GET /sleepy?id=1": "time-based",
		"POST /search":     "error-based",
	}
	for k, tech := range want {
		if f, ok := got[k]; !ok || technique(f) != tech {
			t.Errorf("%s: got %+v, want %s", k, f.Evidence.Data, tech)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding: %s (%s)", k, technique(got[k]))
		}
	}
}

// TestBooleanServerErrors: a false condition answered with a server error
// counts only while it keeps being one, with the original value answered
// as before (a server that errors now and then under load, WebGoat's quiz,
// isn't SQL injection); one that errors on it every time is.
func TestBooleanServerErrors(t *testing.T) {
	t.Parallel()
	cond := regexp.MustCompile(`' AND '(\d+)'='(\d+)$`)
	for _, tc := range []struct {
		name     string
		failures int // false conditions answered with a 500, then 200s
		want     int
	}{{"now and then", 2, 0}, {"every time", 1000, 1}} {
		var n int
		mux := http.NewServeMux()
		mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("name")
			if m := cond.FindStringSubmatch(v); m != nil && m[1] != m[2] {
				if n < tc.failures {
					n++
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
			}
			fmt.Fprint(w, "<html><p>Widget</p></html>")
		})
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/item?name=widget">w</a>`) })
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, sqli.Check{})
		if got := len(enginetest.Find(rep, "inject.sqli")); got != tc.want {
			t.Errorf("%s: %d findings, want %d", tc.name, got, tc.want)
		}
		srv.Close()
	}
}

// TestIdentifierErrors: a value used as a column name, quoted as an
// identifier (Directus's sort, through Knex): any unknown name errors,
// quoted or not, and isn't injection. A value quoted as a string, whose
// quote breaks the statement, is.
func TestIdentifierErrors(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/folders", func(w http.ResponseWriter, r *http.Request) {
		col := r.URL.Query().Get("sort")
		if col != "name" && col != "id" {
			w.WriteHeader(500)
			fmt.Fprintf(w, `{"errors":[{"message":"select * from folders order by %s asc - SQLITE_ERROR: no such column: folders.%s"}]}`,
				"`folders`.`"+strings.ReplaceAll(col, "`", "``")+"`", col)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	})
	mux.HandleFunc("/items", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("title"); strings.Count(q, "'")%2 == 1 {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"errors":[{"message":"SQLITE_ERROR: unrecognized token: \"'`+q+`'\""}]}`)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/folders?sort=name">f</a> <a href="/items?title=notes">i</a>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, sqli.Check{})
	var got []string
	for _, f := range enginetest.Find(rep, "inject.sqli") {
		got = append(got, f.Location.Parameter)
	}
	if fmt.Sprint(got) != "[title]" {
		t.Errorf("findings at %v, want [title]", got)
	}
}

// TestAlternatingPage: a form whose answer alternates with the requests,
// whatever is sent (it saves, then has nothing to save: Gitea's file
// editor), isn't injectable by turn.
func TestAlternatingPage(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	n := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /edit", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		n++
		saved := n%2 == 1
		mu.Unlock()
		if saved {
			fmt.Fprint(w, "<html><p>Saved.</p></html>")
			return
		}
		fmt.Fprint(w, "<html><p>No changes to save.</p></html>")
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<form method="post" action="/edit"><input name="message" value="Update README"><button>Commit</button></form>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, sqli.Check{})
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 0 {
		t.Errorf("findings: %+v", f[0].Evidence.Data)
	}
}

var updatexmlRe = regexp.MustCompile(`^\d+ AND updatexml\(1,concat\(0x7e,0x([0-9a-f]+),0x([0-9a-f]+),\((\d+)\*(\d+)\)\),1\)$`)

// TestErrorExtraction: a number in an INSERT (Zabbix's profileIdx2,
// CVE-2016-10134) errs on 1' and on the balanced 1” alike; the database
// computing a marker and product into its XPATH error makes it certain. A
// server that quotes the value (and errs on any non-number) reports nothing.
func TestErrorExtraction(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("idx2")
			if _, err := strconv.Atoi(v); err == nil {
				fmt.Fprint(w, "<html>ok</html>")
				return
			}
			if !vulnerable {
				fmt.Fprintf(w, "Error in query [INSERT INTO p (idx2) VALUES ('%s')] [Incorrect integer value: '%s' for column 'idx2' at row 1]", v, v)
				return
			}
			if m := updatexmlRe.FindStringSubmatch(v); m != nil {
				a, _ := strconv.ParseInt(m[3], 10, 64)
				b, _ := strconv.ParseInt(m[4], 10, 64)
				h1, _ := hex.DecodeString(m[1])
				h2, _ := hex.DecodeString(m[2])
				fmt.Fprintf(w, "Error in query [INSERT INTO p (idx2) VALUES (%s)] [XPATH syntax error: '~%s%s%d']", v, h1, h2, a*b)
				return
			}
			fmt.Fprintf(w, "Error in query [INSERT INTO p (idx2) VALUES (%s)] [%s near '%s' at line 1]", v, mysqlErr, v)
		})
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `<a href="/rpc?idx2=1">r</a>`)
		})
		srv := httptest.NewServer(mux)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, sqli.Check{})
		srv.Close()
		fs := enginetest.Find(rep, "inject.sqli")
		if !vulnerable {
			if len(fs) != 0 {
				t.Errorf("quoted value: %v", fs)
			}
			continue
		}
		if len(fs) != 1 || fs[0].Confidence != finding.ConfidenceCertain || fs[0].Evidence.Data["extracted"] == "" {
			t.Errorf("injectable number: %v", fs)
		}
	}
}

// TestSampleBreaksStatement: a value written into a query as a table name
// (SkyWalking's metricName on H2): the page's own value, a number, is a
// syntax error already, so the input is tested from a word, which H2 only
// can't find; a quote after the word breaks the statement, two don't.
func TestSampleBreaksStatement(t *testing.T) {
	ident := regexp.MustCompile(`^[A-Za-z_]\w*$`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("metric")
		if r.URL.Path != "/logs" {
			fmt.Fprint(w, `<html><a href="/logs?metric=1">Logs</a></html>`)
			return
		}
		sql := "select count(1) total from (select 1 from " + v + " where 1=1)"
		switch base := strings.ReplaceAll(v, "''", ""); {
		case ident.MatchString(base):
			fmt.Fprintf(w, `{"errors":[{"message":"Table \"%s\" not found; SQL statement: %s"}]}`, strings.ToUpper(base), sql)
		default:
			fmt.Fprintf(w, `{"errors":[{"message":"Syntax error in SQL statement \"%s\"; expected \"identifier\""}]}`, sql)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, sqli.Check{})
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 || f[0].Location.Parameter != "metric" || f[0].Confidence != finding.ConfidenceCertain {
		t.Errorf("findings: %+v", f)
	}
}

// TestOtherValues: a page that puts the input into its query for only some
// of the values the site links to (Dolibarr's viewstatut) is found from one
// of those; where the values are records', no others are tried.
func TestOtherValues(t *testing.T) {
	for _, links := range []int{3, 30} {
		var others atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("status")
			if r.URL.Path != "/orders" {
				fmt.Fprint(w, `<html><a href="/orders?status=-3">To bill</a>`)
				for i := range links {
					fmt.Fprintf(w, `<a href="/orders?status=%d">%d</a>`, i, i)
				}
				return
			}
			if strings.HasPrefix(v, "-3") {
				fmt.Fprint(w, "<html>To bill")
				return
			}
			if strings.HasSuffix(v, "'") {
				others.Add(1)
			}
			if strings.Count(v, "'")%2 == 1 {
				fmt.Fprintf(w, "<html>You have an error in your SQL syntax; check the manual near '%s'", v)
				return
			}
			fmt.Fprint(w, "<html>Orders")
		}))
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, sqli.Check{})
		f := enginetest.Find(rep, "inject.sqli")
		if want := links == 3; (len(f) == 1) != want || (others.Load() > 0) != want {
			t.Errorf("%d links: %d tries, findings %+v", links, others.Load(), f)
		}
	}
}

// TestEmptyListBreaksStatement: a list without options sends nothing, which
// is an error of its own (IN ()); the input is tested from a number.
func TestEmptyListBreaksStatement(t *testing.T) {
	number := regexp.MustCompile(`^\d+( AND \d+=\d+)?$`)
	for _, safe := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method != http.MethodPost {
				fmt.Fprint(w, `<html><form method="post" action="/report"><select name="codes[]" multiple></select><input type="submit" value="Report"></form>`)
				return
			}
			v := r.PostFormValue("codes[]")
			if v == "" || !safe && !number.MatchString(v) {
				fmt.Fprint(w, "<html>You have an error in your SQL syntax; check the manual near ') and'")
				return
			}
			fmt.Fprint(w, "<html>No records")
		}))
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 3}, sqli.Check{})
		if f := enginetest.Find(rep, "inject.sqli"); (len(f) == 1) == safe {
			t.Errorf("safe %v: findings %+v", safe, f)
		}
	}
}
