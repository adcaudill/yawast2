package sqli

import (
	"testing"

	"github.com/adcaudill/yawast2/internal/stack"
)

func TestTimeTemplateOrder(t *testing.T) {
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
