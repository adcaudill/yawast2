package sqli

import (
	"html"
	"regexp"
	"strings"
)

// dbErrors match database error messages leaked into responses.
var dbErrors = []struct {
	dbms string
	re   *regexp.Regexp
}{
	{"MySQL", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s+mysqli?_|mysqli?_(?:fetch_\w+|num_rows|result)\(\) expects parameter|mysql_fetch_|com\.mysql\.jdbc|Unknown column '[^']*' in '(?:where|field list|order) clause'|MySqlException|valid MySQL result`)},
	{"MariaDB", regexp.MustCompile(`(?i)check the manual that (?:corresponds to|fits) your MariaDB server version`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)pg_query\(\)|warning:\s+pg_\w+\(\)|pg_(?:fetch_\w+|num_rows|exec)\(\) expects parameter|unterminated quoted string at or near|syntax error at or near "|org\.postgresql\.util\.PSQLException|ERROR:\s+syntax error at end of input|invalid input syntax for (?:type )?integer`)},
	{"Microsoft SQL Server", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|Incorrect syntax near|Conversion failed when converting the (?:n?varchar) value`)},
	{"Oracle", regexp.MustCompile(`\bORA-\d{5}\b|(?i)quoted string not properly terminated|oracle\.jdbc`)},
	{"SQLite", regexp.MustCompile(`(?i)sqlite3?\.OperationalError|SQLITE_ERROR|unrecognized token: "|near "[^"]*": syntax error`)},
	{"IBM DB2", regexp.MustCompile(`(?i)\bDB2 SQL error|\bSQLCODE=-\d+|com\.ibm\.db2\.jcc`)},
	{"Sybase", regexp.MustCompile(`(?i)\bSybase message\b|com\.sybase\.jdbc|Sybase\.Data\.AseClient`)},
	{"Informix", regexp.MustCompile(`(?i)\bInformix ODBC Driver\b|com\.informix\.jdbc|\bISAM error\b`)},
	{"Firebird", regexp.MustCompile(`(?i)Dynamic SQL Error.{0,40}SQL error code|org\.firebirdsql\.jdbc`)},
	{"Microsoft Access", regexp.MustCompile(`(?i)Microsoft (?:Access|JET Database Engine) (?:Driver|database engine)|\[Microsoft\]\[ODBC Microsoft Access Driver\]|Syntax error (?:\(missing operator\) )?in query expression`)},
	// Java's embedded databases. HSQLDB's messages are lowercase
	// (WebGoat's lessons: "malformed string: 'x''", "unexpected token: 3"),
	// unlike JavaScript's "Unexpected token".
	{"HSQLDB", regexp.MustCompile(`malformed string: '|unexpected token: \S|unexpected end of statement|user lacks privilege or object not found: |org\.hsqldb\.`)},
	{"H2", regexp.MustCompile(`(?i)Syntax error in SQL statement "|org\.h2\.jdbc\.|JdbcSQLSyntaxErrorException`)},
	{"Apache Derby", regexp.MustCompile(`org\.apache\.derby\.|(?i)Lexical error at line \d+, column \d+`)},
	{"Generic", regexp.MustCompile(`(?i)SQLSTATE\[\w+\]|\bODBC (?:SQL Server )?Driver\b|java\.sql\.SQLException|PDOException`)},
}

type hit struct{ dbms, text string }

var (
	tag = regexp.MustCompile(`<[^>]*>`)
	// jsonEscapes are what JSON encoders write for quotes and angle
	// brackets.
	jsonEscapes = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\u0022`, `"`, `\u0027`, `'`, `\u003c`, "<", `\u003e`, ">",
		`\u0026`, "&", `\/`, "/", `\n`, "\n", `\t`, "\t")
)

// normalize returns the body's text as an error message reads: JSON
// escapes undone, HTML tags removed (PHP's <b>Warning</b>:), and HTML
// entities decoded (templates escape the quotes in "near &quot;'&quot;").
func normalize(body []byte) string {
	s := jsonEscapes.Replace(string(body))
	s = tag.ReplaceAllString(s, "")
	return html.UnescapeString(s)
}

func match(body []byte) *hit {
	text := normalize(body)
	for _, e := range dbErrors {
		if m := e.re.FindString(text); m != "" {
			return &hit{dbms: e.dbms, text: m}
		}
	}
	return nil
}

func matchAll(body []byte) map[string]bool {
	text := normalize(body)
	out := map[string]bool{}
	for _, e := range dbErrors {
		if e.re.MatchString(text) {
			out[e.dbms] = true
		}
	}
	return out
}
