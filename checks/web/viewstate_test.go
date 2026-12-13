package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// Real states from test/labs/viewstate: Mono's WebForms page without and
// with a MAC, MyFaces 2.2's plain client-side state, and Mojarra 2.1's
// gzipped one.
const (
	monoNoMAC = "/wEMDAwQAg8BAQhncmVldGluZwEFSGVsbG8ADgEMBQEMEAIAAA4BDAUBDBACDA8BAQRUZXh0AQVhbGljZQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	monoMAC   = "/wEMDAwQAg8BAQhncmVldGluZwEFSGVsbG8ADgEMBQEMEAIAAA4BDAUBDBACDA8BAQRUZXh0AQVhbGljZQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKGqEPRPz7eamXXxJPINKEkhi08wLLzil7AOVII/qws3"
	jsfPlain  = "rO0ABXVyABNbTGphdmEubGFuZy5PYmplY3Q7kM5YnxBzKWwCAAB4cAAAAAJwdAAML2luZGV4LnhodG1s"
	jsfGzip   = "H4sIAAAAAAAAAFvzloG1oLiIQTArsSxRr7QkM0fPI7E4wzexgJX91sHDYgkXmRmY3Bi4cvITU9wSk0vyizwZOEsyilKLM/JzUioK7B0YQICnnANICgAxYwmDTHJ+rl5xaZ5eWmJyarGeS2VeYm5msmNySWZ+XjHQLmGEXY5FRYmVPpnFJRWNl2RnHk+cy8zA6MnAUpxZlVpRADK4nAVEVlQAAMo4KduoAAAA"
)

// msState is Microsoft's ObjectStateFormatter output, built by hand: a
// Triplet of the page's hash, a Triplet holding an ArrayList, a Hashtable,
// indexed strings, an IntEnum, and a Unit, and an array; mac is appended.
func msState(mac int) string {
	b := []byte{0xff, 0x01, 0x10, 0x05, 0x09}
	b = append(b, "783430495"...)
	b = append(b, 0x10, // Triplet
		0x16, 0x02, 0x1e, 0x04, 'T', 'e', 'x', 't', 0x1f, 0x00, // ArrayList: IndexedStringAdd "Text", IndexedString 0
		0x17, 0x01, 0x05, 0x01, 'k', 0x67, // Hashtable {"k": true}
		0x0f, 0x0b, 0x29, 0x03, 'E', 'n', 'm', 0x02, 0x1b, 0, 0, 0, 0, 0, 0, 0x24, 0x40, 1, 0, 0, 0) // Pair(IntEnum, Unit)
	b = append(b, 0x14, 0x2b, 0x00, 0x02, 0x66, 0x64) // Array of the first type: 0, null
	for i := range mac {
		b = append(b, byte(0x9a+i*7))
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestViewStateParse(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 20, 32, 64} {
		d, _ := base64.StdEncoding.DecodeString(msState(n))
		end, err := parseObjectState(d)
		if err != nil || len(d)-end != n {
			t.Errorf("mac %d: end %d of %d, %v", n, end, len(d), err)
		}
	}
	// The minimal state of a page with no controls in its state, as
	// published widely: Pair(Pair("783430495", null), null), no MAC.
	d, _ := base64.StdEncoding.DecodeString("/wEPDwUJNzgzNDMwNDk1ZGQ=")
	if end, err := parseObjectState(d); err != nil || end != len(d) {
		t.Errorf("minimal state: %d of %d, %v", end, len(d), err)
	}
}

func TestViewState(t *testing.T) {
	t.Parallel()
	form := func(name, value string) string {
		return fmt.Sprintf(`<html><body><form method="post"><input type="hidden" name="%s" id="x" value="%s" /></form></body></html>`, name, value)
	}
	min, _ := base64.StdEncoding.DecodeString("/wEPDwUJNzgzNDMwNDk1ZGQ=")
	minimalMAC := base64.StdEncoding.EncodeToString(append(min, []byte("0123456789abcdefghij")...)) // HMACSHA1's 20 bytes
	pages := map[string]string{
		"/ms-nomac":       form("__VIEWSTATE", msState(0)),
		"/ms-minimal":     form("__VIEWSTATE", "/wEPDwUJNzgzNDMwNDk1ZGQ="),
		"/ms-mac":         form("__VIEWSTATE", msState(20)),
		"/ms-mac256":      form("__VIEWSTATE", msState(32)),
		"/ms-minimal-mac": form("__VIEWSTATE", minimalMAC),
		"/encrypted":      form("__VIEWSTATE", "5ExRaWCIpthZglAnQVtnihGDwyEbWyAwzSjxyrz8LRJs"),
		"/mono-nomac":     form("__VIEWSTATE", monoNoMAC),
		"/mono-mac":       form("__VIEWSTATE", monoMAC),
		"/jsf-plain":      form("javax.faces.ViewState", jsfPlain),
		"/jsf-gzip":       form("jakarta.faces.ViewState", jsfGzip),
		"/jsf-server":     form("javax.faces.ViewState", "-5633842225727796144:-2534391731142407770"),
		"/jsf-encrypted":  form("javax.faces.ViewState", "sjCnTLZhpnrTEhCxsFLgSVbmSjwIOUL4gZ5gMTyZeTz6"),
	}
	var links strings.Builder
	for p := range pages {
		links.WriteString(`<a href="` + p + `">x</a>`)
	}
	mux := http.NewServeMux()
	for p, body := range pages {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html><body>"+links.String()+"</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}, ViewState{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.RuleID + " " + f.Confidence.String()
	}
	want := map[string]string{
		"/ms-nomac":   ruleViewStateNoMAC + " certain",
		"/ms-minimal": ruleViewStateNoMAC + " certain",
		"/mono-nomac": ruleViewStateNoMAC + " firm",
		"/jsf-plain":  ruleJSFStateUnsigned + " certain",
		"/jsf-gzip":   ruleJSFStateUnsigned + " certain",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
