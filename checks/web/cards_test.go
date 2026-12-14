package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCardNumbers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		text, want string // want: masked numbers and issuers, or ""
	}{
		{"Card: 4539148803436467.", "************6467 Visa"},
		{"Card 4539 1488 0343 6467 on file", "************6467 Visa"},
		{"Card 4539-1488-0343-6467", "************6467 Visa"},
		{"amex 3437 821946 02511", "***********2511 American Express"},
		{`{"pan":"5278451900283739"}`, "************3739 Mastercard"},
		{"2222401768932152", "************2152 Mastercard"},
		{"6011602819374627", "************4627 Discover"},
		{"3569120348750129", "************0129 JCB"},
		{"6219837465029139", "************9139 UnionPay"},
		// Fails the Luhn check (last digit changed).
		{"4539148803436468", ""},
		// Passes Luhn, but no issuer starts so (an order number).
		{"9999999999999995", ""},
		// Mixed separators, or between only some groups.
		{"4539 1488-0343 6467", ""},
		{"45391488-03436467", ""},
		{"4539 148803436467", ""},
		// Inside a longer number, a word, or a decimal.
		{"14539148803436467", ""},
		{"45391488034364671", ""},
		{"id4539148803436467", ""},
		{"4539148803436467.5", ""},
		// Providers' test numbers, and placeholders.
		{"Use 4242 4242 4242 4242 to test", ""},
		{"4111111111111111", ""},
		{"378282246310005", ""},
		{"4340000000000001", ""},
		// 13 and 19 digits aren't looked for.
		{"4222222222222", ""},
	}
	for _, tt := range tests {
		var got []string
		for _, c := range cardNumbers(tt.text) {
			got = append(got, c.masked+" "+c.issuer)
		}
		if strings.Join(got, "|") != tt.want {
			t.Errorf("%q: got %q, want %q", tt.text, got, tt.want)
		}
	}
}

// TestCardNumberFinding: a page showing card numbers is reported once,
// with every number masked in the evidence; a script's numbers, and a
// page's code examples, aren't looked at.
func TestCardNumberFinding(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "var big = 4539148803436467;")
		case "/docs":
			fmt.Fprint(w, `<html><body><pre>curl -d card=5278451900283739</pre></body></html>`)
		case "/orders":
			fmt.Fprint(w, `<html><body><table><tr><td>4539 1488 0343 6467</td></tr><tr><td>343782194602511</td></tr></table></body></html>`)
		default:
			fmt.Fprint(w, `<html><head><script src="/app.js"></script></head><body><a href="/orders">Orders</a> <a href="/docs">Docs</a></body></html>`)
		}
	})
	rep := scan(t, h, false, Content{})
	fs := rules(rep)[ruleCardNumber]
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/orders") || fs[0].Evidence.Data["count"] != "2" ||
		fs[0].Evidence.Data["issuers"] != "Visa, American Express" {
		t.Fatalf("%+v", fs)
	}
	ev := fmt.Sprintf("%+v %+v %s", fs[0].Evidence.Response, fs[0].Evidence.Data, fs[0].Evidence.Highlight)
	for _, full := range []string{"4539148803436467", "4539 1488 0343 6467", "343782194602511"} {
		if strings.Contains(ev, full) {
			t.Errorf("full number %q kept in the evidence", full)
		}
	}
	if !strings.Contains(ev, "************6467") {
		t.Errorf("masked number missing: %s", ev)
	}
}
