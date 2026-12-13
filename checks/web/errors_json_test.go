package web

import (
	"net/http"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestJSONData: a match in a successful JSON answer's data isn't an error;
// one in an error field is, as is any in an error status.
func TestJSONData(t *testing.T) {
	t.Parallel()
	mk := func(status int, body string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}}, Body: []byte(body)}
	}
	for _, c := range []struct {
		status int
		body   string
		at     string
		want   bool
	}{
		{200, `{"info":{"databaseProduct":"PostgreSQL 16.16","databaseDriver":"x"}}`, "PostgreSQL", true},
		{200, `{"config":{"groupsDn":["ou=groups,dc=example,dc=org"]}}`, "ou=groups", true},
		{200, `{"error":"ERROR: syntax error at or near \"x\" PostgreSQL"}`, "PostgreSQL", false},
		{200, `{"status":"fail","message":"SQLSTATE[42000]"}`, "SQLSTATE", false},
		{500, `{"databaseProduct":"PostgreSQL 16.16"}`, "PostgreSQL", false},
	} {
		ex := mk(c.status, c.body)
		off := len(c.body[:indexOf(c.body, c.at)])
		if got := jsonData(ex, off); got != c.want {
			t.Errorf("%s: %v", c.body, got)
		}
	}
}

func indexOf(s, sub string) int {
	for i := range len(s) - len(sub) + 1 {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
