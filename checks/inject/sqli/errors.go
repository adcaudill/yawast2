package sqli

import "regexp"

// dbErrors match database error messages leaked into responses.
var dbErrors = []struct {
	dbms string
	re   *regexp.Regexp
}{
	{"MySQL", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s+mysqli?_|mysql_fetch_|com\.mysql\.jdbc|Unknown column '[^']*' in '(?:where|field list|order) clause'|MySqlException|valid MySQL result`)},
	{"MariaDB", regexp.MustCompile(`(?i)check the manual that (?:corresponds to|fits) your MariaDB server version`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)pg_query\(\)|unterminated quoted string at or near|syntax error at or near "|org\.postgresql\.util\.PSQLException|ERROR:\s+syntax error at end of input|invalid input syntax for (?:type )?integer`)},
	{"Microsoft SQL Server", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|Incorrect syntax near|Conversion failed when converting the (?:n?varchar) value`)},
	{"Oracle", regexp.MustCompile(`\bORA-\d{5}\b|(?i)quoted string not properly terminated|oracle\.jdbc`)},
	{"SQLite", regexp.MustCompile(`(?i)sqlite3?\.OperationalError|SQLITE_ERROR|unrecognized token: "|near "[^"]*": syntax error`)},
	{"Generic", regexp.MustCompile(`(?i)SQLSTATE\[\w+\]|\bODBC (?:SQL Server )?Driver\b|java\.sql\.SQLException|PDOException`)},
}

type hit struct{ dbms, text string }

func match(body []byte) *hit {
	for _, e := range dbErrors {
		if m := e.re.Find(body); m != nil {
			return &hit{dbms: e.dbms, text: string(m)}
		}
	}
	return nil
}

func matchAll(body []byte) map[string]bool {
	out := map[string]bool{}
	for _, e := range dbErrors {
		if e.re.Match(body) {
			out[e.dbms] = true
		}
	}
	return out
}
