package sqli

import (
	"html"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/needle"
)

// dbErrors match database error messages leaked into responses.
var dbErrors = []struct {
	dbms string
	re   *needle.Regexp
}{
	{"MySQL", needle.MustCompile(`(?i)you have an error in your sql syntax|warning:\s+mysqli?_|mysqli?_(?:fetch_\w+|num_rows|result)\(\) expects parameter|mysql_fetch_|com\.mysql\.jdbc|Unknown column '[^']*' in '(?:where|field list|order) clause'|MySqlException|valid MySQL result`)},
	{"MariaDB", needle.MustCompile(`(?i)check the manual that (?:corresponds to|fits) your MariaDB server version`)},
	{"PostgreSQL", needle.MustCompile(`(?i)pg_query\(\)|warning:\s+pg_\w+\(\)|pg_(?:fetch_\w+|num_rows|exec)\(\) expects parameter|unterminated quoted string at or near|syntax error at or near "|org\.postgresql\.util\.PSQLException|ERROR:\s+syntax error at end of input|invalid input syntax for (?:type )?integer`)},
	{"Microsoft SQL Server", needle.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|Incorrect syntax near|Conversion failed when converting the (?:n?varchar) value`)},
	{"Oracle", needle.MustCompile(`\bORA-\d{5}\b|(?i)quoted string not properly terminated|oracle\.jdbc`)},
	{"SQLite", needle.MustCompile(`(?i)sqlite3?\.OperationalError|SQLITE_ERROR|unrecognized token: "|near "[^"]*": syntax error`)},
	{"IBM DB2", needle.MustCompile(`(?i)\bDB2 SQL error|\bSQLCODE=-\d+|com\.ibm\.db2\.jcc`)},
	{"Sybase", needle.MustCompile(`(?i)\bSybase message\b|com\.sybase\.jdbc|Sybase\.Data\.AseClient`)},
	{"Informix", needle.MustCompile(`(?i)\bInformix ODBC Driver\b|com\.informix\.jdbc|\bISAM error\b`)},
	{"Firebird", needle.MustCompile(`(?i)Dynamic SQL Error.{0,40}SQL error code|org\.firebirdsql\.jdbc`)},
	{"Microsoft Access", needle.MustCompile(`(?i)Microsoft (?:Access|JET Database Engine) (?:Driver|database engine)|\[Microsoft\]\[ODBC Microsoft Access Driver\]|Syntax error (?:\(missing operator\) )?in query expression`)},
	// Java's embedded databases. HSQLDB's messages are lowercase
	// (WebGoat's lessons: "malformed string: 'x''", "unexpected token: 3"),
	// unlike JavaScript's "Unexpected token".
	{"HSQLDB", needle.MustCompile(`malformed string: '|unexpected token: \S|unexpected end of statement|user lacks privilege or object not found: |org\.hsqldb\.`)},
	{"H2", needle.MustCompile(`(?i)Syntax error in SQL statement "|org\.h2\.jdbc\.|JdbcSQLSyntaxErrorException`)},
	{"Apache Derby", needle.MustCompile(`org\.apache\.derby\.|(?i)Lexical error at line \d+, column \d+`)},
	{"Generic", needle.MustCompile(`(?i)SQLSTATE\[\w+\]|\bODBC (?:SQL Server )?Driver\b|java\.sql\.SQLException|PDOException`)},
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
	text := needle.NewText(normalize(body))
	for _, e := range dbErrors {
		if !e.re.In(text) {
			continue
		}
		if m := e.re.FindString(text.String()); m != "" {
			return &hit{dbms: e.dbms, text: m}
		}
	}
	return nil
}

func matchAll(body []byte) map[string]bool {
	text := needle.NewText(normalize(body))
	out := map[string]bool{}
	for _, e := range dbErrors {
		if e.re.In(text) && e.re.MatchString(text.String()) {
			out[e.dbms] = true
		}
	}
	return out
}
