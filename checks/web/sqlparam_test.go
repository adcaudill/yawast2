package web

import (
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestSQLStatement(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]bool{
		"SELECT id, total FROM orders WHERE status = 'open'": true,
		"select * from users":                                true,
		"SELECT name FROM products ORDER BY price":           true,
		"select count(*) from t_log where day >= 3":          true,
		"select max(price) from items":                       true,
		"SELECT name FROM products WHERE id IN (1,2)":        true,
		"INSERT INTO audit (who, what) VALUES ('a', 'b')":    true,
		"UPDATE prefs SET theme = 'dark' WHERE id = 3":       true,
		"DELETE FROM carts WHERE id = 7":                     true,
		"Please select one from the list where you want":     false,
		"select a size from the menu":                        false,
		"Update your profile settings":                       false,
		"delete from cart":                                   false,
		"selected items from catalog":                        false,
		"Choose: select name from users":                     false,
	} {
		if got := sqlStatement(v) != ""; got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// TestSQLParams: a hidden field holding a query is reported, with the page
// that gave it; an ordinary value and the scan's own target request aren't.
func TestSQLParams(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("http://example.test/reports")
	pts := []inject.Point{
		{Method: "GET", URL: u, Location: inject.LocQuery, Name: "q", Value: "SELECT id, total FROM orders WHERE status = 'open'", Source: "form@http://example.test/"},
		{Method: "GET", URL: u, Location: inject.LocQuery, Name: "report", Value: "open-orders", Source: "form@http://example.test/"},
		{Method: "POST", URL: u, Location: inject.LocForm, Name: "sql", Value: "select * from users", Source: "target"},
	}
	rep := enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive, enginetest.Seed{Points: pts}, SQLParams{})
	fs := enginetest.Find(rep, ruleSQLStatement)
	if len(fs) != 1 || fs[0].Location.Parameter != "q" || fs[0].Evidence.Data["statement"] == "" {
		t.Fatalf("findings: %+v", fs)
	}
}
