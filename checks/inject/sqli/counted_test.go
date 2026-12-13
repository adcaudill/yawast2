package sqli

import (
	"strings"
	"testing"
)

// TestCounted: a counted template fills in the counting query and its
// iteration count, for every database that needs one.
func TestCounted(t *testing.T) {
	t.Parallel()
	n := 0
	for _, tt := range timeTemplates {
		if tt.count == 0 {
			continue
		}
		n++
		p := tt.counted(1234)
		if strings.Contains(p, "{") || !strings.Contains(p, "x<1234") {
			t.Errorf("%s %q: %s", tt.dbms, tt.tmpl, p)
		}
		if _, ok := counters[tt.dbms]; !ok {
			t.Errorf("%s: no counting query", tt.dbms)
		}
	}
	if n == 0 {
		t.Error("no counted templates")
	}
	if got := (timeTemplate{dbms: "SQLite", tmpl: " AND {n}={c}"}).counted(5); got !=
		" AND 5=(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<5) SELECT count(*) FROM c)" {
		t.Errorf("SQLite: %s", got)
	}
}
