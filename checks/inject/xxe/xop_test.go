package xxe_test

import (
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/xxe"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

var xopHref = regexp.MustCompile(`<xop:Include [^>]*href="([^"]+)"`)

// soapService is an MTOM SOAP service that refuses DOCTYPEs; fetches
// resolves an XOP include's file: href (CXF before 3.5.5), answering the
// element's content base64-encoded, as CXF does.
func soapService(fetches bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		doc := string(body)
		if mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "multipart/related" {
			part, err := multipart.NewReader(strings.NewReader(doc), params["boundary"]).NextPart()
			if err != nil {
				http.Error(w, "bad package", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(part)
			doc = string(b)
		}
		if strings.Contains(doc, "<!DOCTYPE") {
			http.Error(w, "<soap:Fault>DOCTYPE is not allowed</soap:Fault>", http.StatusInternalServerError)
			return
		}
		if m := xopHref.FindStringSubmatch(doc); m != nil {
			if fetches && m[1] == "file:///etc/passwd" {
				fmt.Fprintf(w, "<soap:Envelope><return>Model{text='%s'}</return></soap:Envelope>", base64.StdEncoding.EncodeToString([]byte(passwd)))
				return
			}
			http.Error(w, "<soap:Fault>No attachment for id "+m[1]+"</soap:Fault>", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, "<soap:Envelope><return>Model{text='sample'}</return></soap:Envelope>")
	}
}

// TestXXEXOP: a SOAP body sent as MTOM with an XOP include of /etc/passwd,
// answered with the file base64-encoded, is reported (technique
// xop-include); a service that won't fetch the include isn't.
func TestXXEXOP(t *testing.T) {
	t.Parallel()
	const envelope = `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Body><m:test xmlns:m="http://service.namespace/"><arg0><text>sample</text></arg0></m:test></soap:Body></soap:Envelope>`
	for _, fetches := range []bool{true, false} {
		srv := httptest.NewServer(soapService(fetches))
		u, _ := url.Parse(srv.URL + "/test")
		pts := inject.FromRequest("POST", u, "text/xml", envelope, nil, "test")
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: pts}, xxe.Check{})
		srv.Close()
		var techniques []string
		for _, f := range rep.Findings {
			techniques = append(techniques, f.Evidence.Data["technique"])
		}
		want := "[]"
		if fetches {
			want = "[xop-include]"
		}
		if fmt.Sprint(techniques) != want {
			t.Errorf("fetches %v: %v, want %s", fetches, techniques, want)
		}
	}
}
