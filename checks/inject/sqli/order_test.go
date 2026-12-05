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
