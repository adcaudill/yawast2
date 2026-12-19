package web

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestRangeAmplification: a server answering each of many overlapping
// ranges with the file (Rack before 2.2.8.1, CVE-2024-26141) is reported;
// Go's http.ServeContent, which ignores ranges adding up to more than the
// file, isn't.
func TestRangeAmplification(t *testing.T) {
	const css = "body{color:#333}"
	for _, each := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/site.css" {
				fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/site.css"></head></html>`)
				return
			}
			rg := r.Header.Get("Range")
			if !each || rg == "" {
				http.ServeContent(w, r, "site.css", time.Time{}, strings.NewReader(css))
				return
			}
			var b bytes.Buffer
			for range strings.Count(rg, ",") + 1 {
				fmt.Fprintf(&b, "--B\r\nContent-Type: text/css\r\nContent-Range: bytes 0-%d/%d\r\n\r\n%s\r\n", len(css)-1, len(css), css)
			}
			b.WriteString("--B--\r\n")
			w.Header().Set("Content-Type", "multipart/byteranges; boundary=B")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(b.Bytes())
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, RangeAmplification{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleRangeAmplified)) == 1; got != each {
			t.Errorf("each range answered %v: found %v", each, got)
		}
	}
}
