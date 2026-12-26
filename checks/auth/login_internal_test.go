package auth

import (
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestSignedOutAnswer: what a page answers without the session is told by
// a sign-in form in its place, or by a message that's always the same; not
// by a page anyone may see, whatever changes in it.
func TestSignedOutAnswer(t *testing.T) {
	t.Parallel()
	page := func(s string) *httpx.Exchange { return &httpx.Exchange{Body: []byte(s)} }
	long := strings.Repeat("<p>An order.</p>", 40)
	form := `<form><input name="p" type='password'></form>`
	for name, c := range map[string]struct {
		signed, anon, again string
		out, in             string // what it's asked about: signed out, and in; "" out for nothing told
	}{
		"form":            {long, form + "token 1", form + "token 2", form + "token 3", long + "more"},
		"message":         {long, "No session data!", "No session data!", "No session data!", long},
		"form in both":    {long + form, form + "1", form + "2", "", ""},
		"public, a clock": {long + "12:01:07", long + "12:01:08", long + "12:01:08", "", ""},
		"public":          {long, long, long, "", ""},
		"message varies":  {long, "No session: 81af", "No session: 9c02", "", ""},
	} {
		tell := signedOutAnswer(page(c.signed), page(c.anon), page(c.again))
		if (tell != nil) != (c.out != "") {
			t.Errorf("%s: told: %v", name, tell != nil)
			continue
		}
		if tell != nil && (!tell(page(c.out)) || tell(page(c.in))) {
			t.Errorf("%s: signed out %v, signed in %v", name, tell(page(c.out)), tell(page(c.in)))
		}
	}
}
