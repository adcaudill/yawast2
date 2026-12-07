package sqli

import "testing"

// TestMatchEscaped: errors are recognized however the page escapes them.
func TestMatchEscaped(t *testing.T) {
	for body, dbms := range map[string]string{
		`<p>near &quot;&#39;&quot;: syntax error</p>`:                                         "SQLite", // a template's escaping
		`{"error":"near \"'\": syntax error"}`:                                                "SQLite", // JSON
		`{"error":"unrecognized token: "'""}`:                                                 "SQLite",
		`<b>Warning</b>:  mysqli_fetch_assoc() expects parameter 1 to be mysqli_result`:       "MySQL",
		`<b>Warning</b>:  pg_fetch_array() expects parameter 1 to be resource, boolean given`: "PostgreSQL",
		`ERROR: syntax error at or near &quot;&#39;&quot;`:                                    "PostgreSQL",
		`DB2 SQL error: SQLCODE=-104, SQLSTATE=42601`:                                         "IBM DB2",
		`[Microsoft][ODBC Microsoft Access Driver] Syntax error in query expression`:          "Microsoft Access",
	} {
		if h := match([]byte(body)); h == nil || h.dbms != dbms {
			t.Errorf("%s: got %+v, want %s", body, h, dbms)
		}
	}
	if h := match([]byte(`<p>Search results for "near": 3 items</p>`)); h != nil {
		t.Errorf("false match: %+v", h)
	}
}
