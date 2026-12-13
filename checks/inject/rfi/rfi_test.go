package rfi_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/rfi"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

var phpEcho = regexp.MustCompile(`^<\?php echo strrev\('([a-z]+)'\); \?>`)

// dataContent is what PHP reads from a data: URL.
func dataContent(v string) (string, bool) {
	switch {
	case strings.HasPrefix(v, "data://text/plain;base64,"):
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "data://text/plain;base64,"))
		return string(b), err == nil
	case strings.HasPrefix(v, "data://text/plain,"):
		s, err := url.PathUnescape(strings.TrimPrefix(v, "data://text/plain,"))
		return s, err == nil
	}
	return "", false
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// TestRFI: a page that includes a URL and runs it is found; one that reads
// a URL and shows it (file reading, not inclusion), one that adds .php and
// keeps the base64 form from decoding, and one that allows only its own
// pages are told apart.
func TestRFI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/index.php": // include($_GET['page'])
			if c, ok := dataContent(v); ok {
				if m := phpEcho.FindStringSubmatch(c); m != nil {
					fmt.Fprint(w, "<main>"+reverse(m[1])+"</main>")
					return
				}
			}
		case "/suffix.php": // include($_GET['page'] . '.php'): base64 breaks, plain works
			if strings.HasPrefix(v, "data://text/plain,") {
				if c, ok := dataContent(v); ok {
					if m := phpEcho.FindStringSubmatch(c); m != nil {
						fmt.Fprint(w, "<main>"+reverse(m[1])+".php</main>")
						return
					}
				}
			}
		case "/read.php": // echo htmlspecialchars(file_get_contents($_GET['page']))
			if c, ok := dataContent(v); ok {
				fmt.Fprint(w, "<pre>"+strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(c)+"</pre>")
				return
			}
		}
		fmt.Fprint(w, "<main>Home</main>")
	}))
	defer srv.Close()
	pt := func(path string) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		return inject.Point{Method: "GET", URL: u, Name: "page", Value: "home.php", Location: inject.LocQuery}
	}
	seed := enginetest.Seed{Points: []inject.Point{pt("/index.php"), pt("/suffix.php"), pt("/read.php"), pt("/safe.php")}}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, seed, rfi.Check{})
	var got []string
	for _, f := range enginetest.Find(rep, "inject.rfi") {
		u, _ := url.Parse(f.Location.URL)
		got = append(got, u.Path+" "+f.Evidence.Data["technique"]+" "+f.Confidence.String())
	}
	sort.Strings(got)
	want := []string{"/index.php data URL certain", "/suffix.php data URL certain"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
