package needle

import (
	"slices"
	"testing"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	for expr, want := range map[string][]string{
		`(?i)Unknown column '[^']*' in`:       {"unknown column '"},
		`\bORA-\d{5}\b|(?i)oracle\.jdbc`:      {"ora-", "oracle.jdbc"},
		`(?i)warning:\s+pg_\w+\(\)`:           {"warning:"},
		`(?i)near "[^"]*": syntax error`:      {`": syntax error`},
		`(?:abc)?\d+`:                         nil,
		`abc|\d+`:                             nil,
		`(?:abc)+x*(def){0,2}`:                {"abc"},
		`(?i)mysql_fetch_|mysql_num_|sqlite3`: {"mysql_", "sqlite3"},
	} {
		if got := MustCompile(expr).needs; !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", expr, got, want)
		}
	}
}

func TestIn(t *testing.T) {
	t.Parallel()
	re := MustCompile(`(?i)task failed`)
	for text, want := range map[string]bool{
		"The TASK FAILED.": true,
		"the task is done": false,
		"ta\u017fk failed": true, // (?i) takes the long s for an s
		"tas\u212a failed": true, // and the kelvin sign for a k
		"":                 false,
	} {
		tx := NewText(text)
		if got := re.In(tx); got != want || re.MatchString(text) && !got {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}
