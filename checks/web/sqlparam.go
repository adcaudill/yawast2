package web

import (
	"bytes"
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SQLParams{}) }

const ruleSQLStatement = "http.sql-statement"

// SQLParams finds SQL statements in the requests the site has its visitors
// send: a form's default or hidden value, a link's query, an API request
// its scripts make. A server that takes SQL from the client runs whatever
// the client sends instead; no injection is needed.
//
// Only whole statements count, matched strictly so that English doesn't:
// SELECT with a column list (columns, *, or function calls) and a FROM,
// and then (unless the list is *, has commas, or calls a function) a WHERE
// comparison, ORDER BY, GROUP BY, a JOIN, or LIMIT; INSERT INTO ... VALUES
// (; UPDATE ... SET column =; DELETE FROM ... WHERE a comparison. Values
// the scan was given (--data) aren't the site's, and aren't read. No
// requests of its own.
type SQLParams struct{}

func (SQLParams) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.sql-params",
		Name: "SQL statements in request parameters",
		Description: "Finds whole SQL statements in the values the site's own forms, links, and scripts send: a server " +
			"that takes SQL from the client runs whatever it's sent. No requests of its own.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"injection", "sql"},
		Rules:         []string{ruleSQLStatement},
	}
}

const sqlIdent = "[\\w.\\[\\]\"`]+"

var (
	sqlColumn = `(?:\*|\w+\([^()]*\)|` + sqlIdent + `)(?:\s+as\s+\w+)?`
	sqlSelect = regexp.MustCompile(`(?is)\bselect\s+(?:distinct\s+|top\s+\d+\s+)?(` + sqlColumn + `(?:\s*,\s*` + sqlColumn + `)*)\s+from\s+` +
		sqlIdent + `(.*)`)
	// sqlClause is what follows SELECT ... FROM table in a statement.
	sqlClause = regexp.MustCompile(`(?is)^\s*(?:(?:as\s+)?\w+\s+)?(?:where\s+` + sqlIdent + `\s*(?:=|<>|!=|<=|>=|<|>|\blike\b|\bin\s*\(|\bis\s+(?:not\s+)?null\b)|` +
		`order\s+by\s|group\s+by\s|(?:inner\s+|left\s+(?:outer\s+)?|right\s+(?:outer\s+)?|cross\s+)?join\s|limit\s+\d)`)
	sqlOther = []*regexp.Regexp{
		regexp.MustCompile(`(?is)\binsert\s+into\s+` + sqlIdent + `\s*(?:\([^)]*\)\s*)?values\s*\(`),
		regexp.MustCompile(`(?is)\bupdate\s+` + sqlIdent + `\s+set\s+` + sqlIdent + `\s*=`),
		regexp.MustCompile(`(?is)\bdelete\s+from\s+` + sqlIdent + `\s+where\s+` + sqlIdent + `\s*(?:=|<>|!=|<=|>=|<|>|\blike\b|\bin\s*\()`),
	}
)

// sqlStatement returns the SQL statement in v, or "".
func sqlStatement(v string) string {
	if len(v) > 8<<10 {
		v = v[:8<<10]
	}
	for _, m := range sqlSelect.FindAllStringSubmatchIndex(v, -1) {
		list, rest := v[m[2]:m[3]], v[m[4]:m[5]]
		if list == "*" || strings.Contains(list, ",") || strings.Contains(list, "(") || sqlClause.MatchString(rest) {
			return strings.TrimSpace(v[m[0]:])
		}
	}
	for _, re := range sqlOther {
		if loc := re.FindStringIndex(v); loc != nil {
			return strings.TrimSpace(v[loc[0]:])
		}
	}
	return ""
}

func (SQLParams) Run(ctx context.Context, env *engine.Env) error {
	pages := facts.SortedPages(env.KB)
	for ctx, p := range facts.EachPoint(ctx, env) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p.Source == "target" {
			continue
		}
		stmt := sqlStatement(p.Value)
		if stmt == "" {
			continue
		}
		if len(stmt) > 300 {
			stmt = stmt[:300]
		}
		var ev finding.Evidence
		if ex := pageWith(pages, p.Value); ex != nil {
			ev = ex.Evidence()
			ev.Highlight = firstWords(p.Value)
		}
		ev.Data = map[string]string{"statement": stmt, "found_in": p.Source}
		env.Emit(finding.Finding{
			RuleID: ruleSQLStatement, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev,
		})
	}
	return nil
}

// pageWith returns the page whose body holds v (as is, HTML-escaped, or
// URL-encoded), where the site gave it to the client.
func pageWith(pages []*httpx.Exchange, v string) *httpx.Exchange {
	forms := [][]byte{[]byte(v), []byte(html.EscapeString(v)), []byte(url.QueryEscape(v)), []byte(strings.ReplaceAll(url.QueryEscape(v), "+", "%20"))}
	for _, ex := range pages {
		for _, f := range forms {
			if bytes.Contains(ex.Body, f) {
				return ex
			}
		}
	}
	return nil
}

// firstWords is the start of v, to highlight in the page that holds it.
func firstWords(v string) string {
	if len(v) > 40 {
		return v[:40]
	}
	return v
}
