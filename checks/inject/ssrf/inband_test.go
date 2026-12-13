package ssrf_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/ssrf"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestInBandSSRF: pages that fetch a URL and show what came back (or the
// error) are found without an out-of-band server, by what only a fetch
// shows; a page that fetches only one site isn't.
func TestInBandSSRF(t *testing.T) {
	client := &http.Client{Timeout: 2 * time.Second}
	// fetch fetches for real, except the metadata address, answered as AWS's
	// instance metadata service would.
	fetch := func(u string) (string, error) {
		if strings.HasPrefix(u, "http://169.254.169.254/latest/meta-data/") || strings.HasPrefix(u, "http://2852039166/latest/meta-data/") {
			return "ami-id\nami-launch-index\nhostname\ninstance-id\nlocal-ipv4\n", nil
		}
		if strings.HasPrefix(u, "http://169.254.") || strings.HasPrefix(u, "http://100.100.") || strings.HasPrefix(u, "http://example.com") {
			return "", fmt.Errorf("timeout")
		}
		// The other ways of writing 127.0.0.1, resolved as a C library's
		// resolver does (Go's own resolver takes none of them, macOS's
		// takes 127.1): the same result on every system.
		if pu, err := url.Parse(u); err == nil {
			switch pu.Hostname() {
			case "127.1", "2130706433", "0x7f000001", "0":
				pu.Host = "127.0.0.1:" + pu.Port()
				u = pu.String()
			}
		}
		resp, err := client.Get(u)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return string(b), nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "<html><head><title>Shop home page</title></head><body>Welcome</body></html>")
		case "/preview": // a link preview: what the URL returned
			if b, err := fetch(u); err == nil {
				fmt.Fprint(w, "<html><body><h1>Preview</h1><pre>"+strings.ReplaceAll(b, "<", "&lt;")+"</pre></body></html>")
				return
			}
			fmt.Fprint(w, "<html><body><h1>Preview</h1><p>Nothing to show.</p></body></html>")
		case "/reader": // reads file: URLs too
			if strings.HasPrefix(u, "file://") {
				b, _ := os.ReadFile(strings.TrimPrefix(u, "file://"))
				fmt.Fprint(w, "<pre>"+string(b)+"</pre>")
				return
			}
			fmt.Fprint(w, "<p>Unsupported.</p>")
		case "/webhook": // tests a webhook: only the outcome
			if _, err := fetch(u); err != nil {
				fmt.Fprint(w, "<p>Delivery failed: "+err.Error()+"</p>")
				return
			}
			fmt.Fprint(w, "<p>Delivered.</p>")
		case "/filtered": // refuses the usual loopback names
			pu, err := url.Parse(u)
			if err != nil || pu.Hostname() == "127.0.0.1" || pu.Hostname() == "localhost" || pu.Hostname() == "169.254.169.254" {
				fmt.Fprint(w, "<p>Not allowed.</p>")
				return
			}
			if b, err := fetch(u); err == nil {
				fmt.Fprint(w, "<pre>"+strings.ReplaceAll(b, "<", "&lt;")+"</pre>")
				return
			}
			fmt.Fprint(w, "<p>Nothing.</p>")
		case "/safe": // only its partner's site
			fmt.Fprint(w, "<p>Only https://partner.example/ is allowed.</p>")
		}
	}))
	defer srv.Close()
	var pts []inject.Point
	for _, p := range []string{"/preview", "/reader", "/webhook", "/filtered", "/safe"} {
		pts = append(pts, point(t, srv.URL, p, "url", "https://partner.example/"))
	}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssrf.Check{})
	var got []string
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got = append(got, u.Path+" "+f.RuleID+" "+f.Evidence.Data["technique"]+f.Evidence.Data["provider"]+" "+f.Confidence.String())
	}
	sort.Strings(got)
	want := []string{
		"/filtered inject.ssrf loopback (short) certain",
		"/filtered inject.ssrf.cloud-metadata address written decimalAWS (IMDSv1) certain",
		"/preview inject.ssrf the target's own page certain",
		"/preview inject.ssrf.cloud-metadata AWS (IMDSv1) certain",
		"/reader inject.ssrf file certain",
		"/webhook inject.ssrf connection error firm",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
