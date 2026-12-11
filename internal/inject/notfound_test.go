package inject

import (
	"errors"
	"net/http"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestNotFoundSame: two not-found pages are the same, whatever they show
// around it; a status that changes isn't.
func TestNotFoundSame(t *testing.T) {
	mk := func(status int, body string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: status, Header: http.Header{}}, Body: []byte(body)}
	}
	a := mk(404, "<h1>Not found</h1><ul><li>Book one</li><li>Book two</li></ul>")
	b := mk(404, "<h1>Not found</h1><ul><li>strrev('abc')</li><li>Book nine</li><li>Book six</li></ul>")
	c := NewComparer(a, a)
	if !c.Same(a, b) {
		t.Error("two 404s differ")
	}
	if c.Same(a, mk(200, "<h1>Book</h1>")) {
		t.Error("a 404 and a 200 are the same")
	}
}

// TestHeaderLineBreak: a header point refuses a payload with a line break.
func TestHeaderLineBreak(t *testing.T) {
	u := mustParse(t, "http://x.test/")
	for _, loc := range []Location{LocHeader, LocCookie} {
		p := Point{Method: "GET", URL: u, Name: "X-Test", Value: "a", Location: loc}
		if _, err := p.Build(t.Context(), "\nid", Append); !errors.Is(err, ErrUnsendable) {
			t.Errorf("%s: %v", loc, err)
		}
		if _, err := p.Build(t.Context(), ";id", Append); err != nil {
			t.Errorf("%s: %v", loc, err)
		}
	}
}
