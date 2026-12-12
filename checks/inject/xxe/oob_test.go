package xxe_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/xxe"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestXXEOutOfBand: a parser that fetches external entities but shows
// nothing and reports no errors is found by the fetch; one that doesn't
// resolve them isn't.
func TestXXEOutOfBand(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	general := regexp.MustCompile(`<!ENTITY ywxxe SYSTEM "(http://[^"]+)">`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if m := general.FindSubmatch(b); m != nil && r.URL.Path == "/import" {
			oobSrv.HitAll(string(m[1]), "dns", "192.0.2.5")
			oobSrv.HitAll(string(m[1]), "http", "192.0.2.5")
		}
		fmt.Fprint(w, "received")
	}))
	defer srv.Close()
	var pts []inject.Point
	for _, path := range []string{"/import", "/safe"} {
		u, _ := url.Parse(srv.URL + path)
		pts = append(pts, inject.FromRequest("POST", u, "application/xml", `<order><sku>A1</sku></order>`, nil, "test")...)
	}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, enginetest.Seed{Points: pts}, xxe.Check{})
	fs := enginetest.Find(rep, "inject.xxe")
	if len(fs) != 1 || fs[0].Location.URL != srv.URL+"/import" || fs[0].Confidence != finding.ConfidenceCertain ||
		fs[0].Evidence.Data["entity"] != "general entity" {
		t.Fatalf("findings: %+v", fs)
	}
}
