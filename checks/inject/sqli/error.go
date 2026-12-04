// Package sqli contains SQL injection checks.
package sqli

import (
	"context"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ErrorBased{}) }

const ruleErrorBased = "inject.sqli.error-based"

// payloads break out of common quoting contexts.
var payloads = []string{"'", `"`, "')", "`"}

// dbErrors match database error messages leaked into responses.
var dbErrors = []struct {
	dbms string
	re   *regexp.Regexp
}{
	{"MySQL", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning:\s+mysqli?_|mysql_fetch_|com\.mysql\.jdbc`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)pg_query\(\)|unterminated quoted string at or near|syntax error at or near "|org\.postgresql\.util\.PSQLException`)},
	{"Microsoft SQL Server", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException`)},
	{"Oracle", regexp.MustCompile(`\bORA-\d{5}\b|(?i)quoted string not properly terminated`)},
	{"SQLite", regexp.MustCompile(`(?i)sqlite3?\.OperationalError|SQLITE_ERROR|unrecognized token: "`)},
}

// ErrorBased sends quote characters to each injection point and looks for
// database errors that were not present in the baseline response.
type ErrorBased struct{}

func (ErrorBased) Meta() engine.Meta {
	return engine.Meta{
		ID:            "inject.sqli.error",
		Name:          "SQL injection (error-based)",
		Description:   "Injects SQL metacharacters into discovered parameters and detects leaked database errors.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"injection", "sqli"},
		Rules:         []string{ruleErrorBased},
	}
}

func (ErrorBased) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) {
			continue
		}
		testPoint(ctx, env, p)
	}
	return nil
}

func testPoint(ctx context.Context, env *engine.Env, p inject.Point) {
	breq, err := p.Baseline(ctx)
	if err != nil {
		return
	}
	base, err := env.HTTP.Do(breq)
	if err != nil {
		env.Log.Debug("baseline failed", "point", p.Key(), "err", err)
		return
	}
	preexisting := matchAll(base.Body)

	for _, payload := range payloads {
		req, err := p.Build(ctx, payload, inject.Append)
		if err != nil {
			return
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		hit := match(ex.Body)
		if hit == nil || preexisting[hit.dbms] {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = hit.text
		ev.Data = map[string]string{"dbms": hit.dbms}
		env.Emit(finding.Finding{
			RuleID:     ruleErrorBased,
			Confidence: finding.ConfidenceFirm,
			Location: finding.Location{
				URL:         p.URL.String(),
				Method:      p.Method,
				Parameter:   p.Name,
				ParameterIn: string(p.Location),
			},
			Evidence: ev,
		})
		return
	}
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

// matchAll reports which DBMS error signatures appear in body.
func matchAll(body []byte) map[string]bool {
	out := map[string]bool{}
	for _, e := range dbErrors {
		if e.re.Match(body) {
			out[e.dbms] = true
		}
	}
	return out
}
