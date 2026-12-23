package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/versions"
)

const testSources = `
php:     {endoflife: php}
jenkins: {endoflife: jenkins, skip: ["2"]}
weekly:  {endoflife: jenkins, only: "2", older: outdated}
iis:     {endoflife: windows, lines: {"10.0": ["2025", "2016"], "8.5": [2012-r2]}}
openssh: {git: repo, tags: '^V_(\d+)_(\d+)_P\d+$', older: outdated}
aspnet:  {latest: 4.0.30319, lines: {"4.0": {latest: 4.0.30319}}}
`

var pages = map[string]string{
	"php": `{"result": {"releases": [
		{"name": "8.6", "isEol": false, "eolFrom": "2099-12-31", "latest": {"name": "8.6.1"}},
		{"name": "8.7-rc", "isEol": false, "eolFrom": null, "latest": {"name": "8.7.0RC1"}},
		{"name": "7", "isEol": true, "eolFrom": "2022-11-28", "latest": {"name": "9.4.58.v20250814"}},
		{"name": "3", "isEol": true, "eolFrom": null, "latest": null}]}}`,
	"jenkins": `{"result": {"releases": [
		{"name": "2", "isEol": false, "eolFrom": null, "latest": {"name": "2.596"}},
		{"name": "2.580", "isEol": false, "eolFrom": null, "latest": {"name": "2.580.3"}}]}}`,
	"windows": `{"result": {"releases": [
		{"name": "2025", "isEol": false, "eolFrom": "2099-11-14", "latest": {"name": "10.0.26100"}},
		{"name": "2016", "isEol": false, "eolFrom": "2027-01-12", "latest": {"name": "10.0.14393"}},
		{"name": "2012-r2", "isEol": true, "eolFrom": "2023-10-10", "latest": {"name": "6.3.9600"}}]}}`,
}

// serve answers as the sources do; one named in down fails.
func serve(t *testing.T, down ...string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.Trim(r.URL.Path, "/")
		if slices.Contains(down, p) {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		fmt.Fprint(w, pages[p])
	}))
	url, tags, wait := endOfLifeURL, remoteTags, retryWait
	endOfLifeURL, retryWait = srv.URL+"/%s/", time.Millisecond
	remoteTags = func(string) ([]string, error) {
		if slices.Contains(down, "openssh") {
			return nil, errors.New("no answer")
		}
		return []string{"V_9_9_P2", "V_10_6_P1", "V_10_5_P1", "V_11_0_PRE1", "ltm-0.30"}, nil
	}
	t.Cleanup(func() { srv.Close(); endOfLifeURL, remoteTags, retryWait = url, tags, wait })
}

func day(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }

func TestUpdate(t *testing.T) {
	sources, err := parseSources([]byte(testSources))
	if err != nil {
		t.Fatal(err)
	}
	serve(t)
	doc, changes, review, failed := update(sources, versions.Document{}, day("2026-12-23"))
	if len(failed)+len(review) > 0 || len(changes) != 6 {
		t.Errorf("changes %v, review %v, failed %v", changes, review, failed)
	}
	want := `{
	"format": 1,
	"as_of": "2026-12-23",
	"products": {
		"aspnet": {"latest": "4.0.30319", "lines": {
			"4.0": {"latest":"4.0.30319"}
		}},
		"iis": {"latest": "10.0", "lines": {
			"10.0": {"latest":"10.0","eol":"2099-11-14"},
			"8.5": {"latest":"8.5","eol":"2023-10-10"}
		}},
		"jenkins": {"latest": "2.580.3", "lines": {
			"2.580": {"latest":"2.580.3"}
		}},
		"openssh": {"latest": "10.6", "older": "outdated"},
		"php": {"latest": "8.6.1", "lines": {
			"8.6": {"latest":"8.6.1","eol":"2099-12-31"},
			"7": {"latest":"9.4.58","eol":"2022-11-28"},
			"3": {"eol":"unknown"}
		}},
		"weekly": {"latest": "2.596", "older": "outdated"}
	}
}
`
	if got := string(encode(doc)); got != want {
		t.Errorf("got:\n%s", got)
	}
	if _, err := versions.Parse(encode(doc), "test"); err != nil {
		t.Error(err)
	}

	// A source that fails keeps its data, and the file its date.
	serve(t, "php", "openssh")
	next, changes, review, failed := update(sources, doc, day("2026-12-27"))
	if len(failed) != 2 || len(changes)+len(review) > 0 || next.AsOf != "2026-12-23" || next.Products["php"].Latest != "8.6.1" {
		t.Errorf("as of %s, changes %v, review %v, failed %v", next.AsOf, changes, review, failed)
	}
}

func TestCompare(t *testing.T) {
	line := func(latest, eol string) versions.Line { return versions.Line{Latest: latest, EOL: eol} }
	was := versions.Product{Latest: "8.6.1", Lines: map[string]versions.Line{"8.6": line("8.6.1", ""), "8.5": line("8.5.9", "2029-12-31"), "7.4": line("7.4.33", "2022-11-28")}}
	with := func(f func(p *versions.Product)) versions.Product {
		p := was
		p.Lines = map[string]versions.Line{}
		for k, v := range was.Lines {
			p.Lines[k] = v
		}
		f(&p)
		return p
	}
	for name, tt := range map[string]struct {
		now             versions.Product
		changes, review int
	}{
		"nothing new":   {was, 0, 0},
		"a release":     {with(func(p *versions.Product) { p.Latest = "8.6.10"; p.Lines["8.6"] = line("8.6.10", "") }), 2, 0},
		"a new line":    {with(func(p *versions.Product) { p.Latest = "8.7.0"; p.Lines["8.7"] = line("8.7.0", "") }), 2, 0},
		"an end set":    {with(func(p *versions.Product) { p.Lines["8.6"] = line("8.6.1", "2030-12-31") }), 1, 0},
		"an end moved":  {with(func(p *versions.Product) { p.Lines["8.5"] = line("8.5.9", "2029-06-30") }), 1, 0},
		"going back":    {with(func(p *versions.Product) { p.Latest = "8.6.0" }), 1, 1},
		"a leap":        {with(func(p *versions.Product) { p.Latest = "2020.51.1" }), 1, 1},
		"a line gone":   {with(func(p *versions.Product) { delete(p.Lines, "8.5") }), 1, 1},
		"alive again":   {with(func(p *versions.Product) { p.Lines["7.4"] = line("7.4.33", "") }), 1, 1},
		"a version out": {with(func(p *versions.Product) { p.Lines["8.5"] = line("", "2029-12-31") }), 1, 1},
	} {
		changes, review := compare(was, tt.now)
		if len(changes) != tt.changes || len(review) != tt.review {
			t.Errorf("%s: changes %v, review %v", name, changes, review)
		}
	}
}

func TestParseSources(t *testing.T) {
	for _, bad := range []string{"x: {}", "x: {endoflife: a, latest: '1'}", "x: {git: a}", "x: {endoflif: a}"} {
		if _, err := parseSources([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	// The real one, and the data made from it, name the same products.
	raw, err := os.ReadFile("../../" + sourcesPath)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := parseSources(raw)
	if err != nil {
		t.Fatal(err)
	}
	db, err := versions.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for name := range sources {
		if db.Check(name, "0").Reason == "product not in version data" {
			t.Errorf("%s isn't in %s: run scripts/update-versions.sh", name, dataPath)
		}
	}
}
