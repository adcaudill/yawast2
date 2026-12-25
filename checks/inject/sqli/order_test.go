package sqli

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
)

func TestTimeTemplateOrder(t *testing.T) {
	t.Parallel()
	first := func(p *stack.Profile) string { return orderedTimeTemplates(p)[0].dbms }

	if got := first(stack.New()); got != "MySQL" {
		t.Errorf("unknown stack: %s first", got)
	}
	p := stack.New()
	p.Add(stack.Database, "postgresql", stack.Firm, stack.Evidence{Signal: "error"})
	if got := first(p); got != "PostgreSQL" {
		t.Errorf("PostgreSQL error seen: %s first", got)
	}
	p = stack.New()
	p.Add(stack.Language, "aspnet", stack.Certain, stack.Evidence{Signal: "X-AspNet-Version"})
	if got := first(p); got != "Microsoft SQL Server" {
		t.Errorf("ASP.NET: %s first", got)
	}
	if n := len(orderedTimeTemplates(p)); n != len(timeTemplates) {
		t.Errorf("templates dropped: %d of %d", n, len(timeTemplates))
	}
}

// TestFrameworkDatabases: WordPress runs on MySQL (or SQLite): the other
// databases' templates are left out, MySQL's first.
func TestFrameworkDatabases(t *testing.T) {
	t.Parallel()
	p := stack.New()
	p.Add(stack.Framework, "wordpress", stack.Firm, stack.Evidence{Signal: "wp-content links"})
	got := orderedTimeTemplates(p)
	if got[0].dbms != "MySQL" {
		t.Errorf("first: %s", got[0].dbms)
	}
	for _, tt := range got {
		if tt.dbms != "MySQL" && tt.dbms != "SQLite" {
			t.Errorf("sent to WordPress: %s %q", tt.dbms, tt.tmpl)
		}
	}
	p = stack.New()
	p.Add(stack.Framework, "wordpress", stack.Tentative, stack.Evidence{Signal: "a guess"})
	if n := len(orderedTimeTemplates(p)); n != len(timeTemplates) {
		t.Errorf("a tentative framework dropped templates: %d of %d", n, len(timeTemplates))
	}
}

// TestFits: a non-numeric value can't sit unquoted in a numeric context,
// nor anything but a name or a number in ORDER BY; a number fits
// everything, as does an empty value.
func TestFits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		context, value string
		want           bool
	}{
		{"numeric", "5", true}, {"numeric", "-1.5", true}, {"numeric", "Smith", false}, {"numeric", "", true},
		{"arithmetic", "10", true}, {"arithmetic", "abc", false},
		{"string", "5", true}, {"string", "Smith", true},
		{"order by", "name", true}, {"order by", "created_at desc", true}, {"order by", "2", true}, {"order by", "a b c", false},
		{"like", "anything", true},
	} {
		if got := fits(c.context, c.value); got != c.want {
			t.Errorf("fits(%q, %q) = %v", c.context, c.value, got)
		}
	}
	for tmpl, want := range map[string]string{" AND (SELECT 1 FROM (SELECT SLEEP({d}))x)": "numeric", "' AND 1=1-- -": "string",
		") AND 1=(SELECT 1)": "numeric", ",(SELECT 1 FROM PG_SLEEP({d}))": "order by", "');WAITFOR DELAY '0:0:{d}'-- -": "string"} {
		if got := templateContext(tmpl); got != want {
			t.Errorf("templateContext(%q) = %q, want %q", tmpl, got, want)
		}
	}
}

// TestTimeTemplatesHere: the other databases' templates are dropped only
// when this address, or this input's own requests, showed one database's
// errors; an error elsewhere on the site, or a second database's, keeps
// them all.
func TestTimeTemplatesHere(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("http://t.example/item?id=1")
	at := func(dbs ...string) *stack.Profile { // name@path
		p := stack.New()
		for _, d := range dbs {
			name, where, _ := strings.Cut(d, "@")
			p.Add(stack.Database, name, stack.Certain, stack.Evidence{Signal: "error", URL: "http://t.example" + where})
		}
		return p
	}
	for _, c := range []struct {
		name string
		p    *stack.Profile
		seen map[string]bool
		only string
	}{
		{"nothing known", stack.New(), nil, ""},
		{"elsewhere", at("postgresql@/other"), nil, ""},
		{"here", at("postgresql@/item"), nil, "PostgreSQL"},
		{"this input's own", stack.New(), map[string]bool{"Oracle": true}, "Oracle"},
		{"two here", at("postgresql@/item", "mysql@/item"), nil, ""},
		{"no templates for it", stack.New(), map[string]bool{"DB2": true}, ""},
	} {
		got := (&tester{p: inject.Point{URL: u}, seen: c.seen}).timeTemplates(c.p)
		if c.only == "" {
			if len(got) != len(timeTemplates) {
				t.Errorf("%s: %d of %d templates", c.name, len(got), len(timeTemplates))
			}
			continue
		}
		if len(got) == 0 || slices.ContainsFunc(got, func(tt timeTemplate) bool { return tt.dbms != c.only }) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
