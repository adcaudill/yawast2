package sqli

import (
	"net/http"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestOnlyScanContent(t *testing.T) {
	page := func(body string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: 200}, Body: []byte("<html><body><h1>Handbook</h1>" + body + "</body></html>")}
	}
	// The sidebar's books, the scan's, in another order.
	a := page(`<a href="/books/ywkpnhwg" data-entity-id="2"><h4>ywkpnhwg'x</h4></a><a href="/books/ywqiwqjb" data-entity-id="3"><h4>ywqiwqjb'x</h4></a>`)
	c := page(`<a href="/books/ywqiwqjb" data-entity-id="3"><h4>ywqiwqjb'x</h4></a><a href="/books/ywzzzzzz" data-entity-id="9"><h4>ywzzzzzz'x</h4></a>`)
	if !onlyScanContent(a, c, nil) {
		t.Error("lists of the scan's records, reshuffled")
	}
	// The site's own text gone: a page the quotes broke.
	broken := page(`<p>Something went wrong.</p>`)
	if onlyScanContent(a, broken, nil) || onlyScanContent(a, a, nil) {
		t.Error("a broken page, or the same page")
	}
}
