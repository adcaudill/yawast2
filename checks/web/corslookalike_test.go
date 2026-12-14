package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCORSLookAlikeChars: an allow-list that takes the site's origin
// followed by anything but a dot or a port (as `^origin(?![.:])` would)
// passes "_"; an exact one passes nothing; a page without CORS gets no
// look-alikes at all.
func TestCORSLookAlikeChars(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"not-a-dot", "exact", "none"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var lookAlikesSent atomic.Int32
			var own string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				o := r.Header.Get("Origin")
				if strings.HasPrefix(o, own) && len(o) > len(own) && strings.HasSuffix(o, ".example.net") && !strings.HasPrefix(o[len(own):], ".") {
					lookAlikesSent.Add(1)
				}
				allowed := false
				switch mode {
				case "not-a-dot":
					allowed = o == own || (strings.HasPrefix(o, own) && !strings.ContainsAny(o[len(own):len(own)+1], ".:"))
				case "exact":
					allowed = o == own
				}
				if allowed {
					w.Header().Set("Access-Control-Allow-Origin", o)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
				fmt.Fprint(w, `{"user":"alice"}`)
			}))
			defer srv.Close()
			own = srv.URL
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CORS{})
			fs := enginetest.Find(rep, ruleCORSReflected)
			switch mode {
			case "not-a-dot":
				if len(fs) != 1 || !strings.HasPrefix(fs[0].Evidence.Data["origin"], own+"_.") {
					t.Errorf("%+v", fs)
				}
			case "exact":
				if len(fs) != 0 {
					t.Errorf("%+v", fs)
				}
			case "none":
				if len(fs) != 0 || lookAlikesSent.Load() != 0 {
					t.Errorf("%d look-alikes sent to a page without CORS: %+v", lookAlikesSent.Load(), fs)
				}
			}
		})
	}
}

// TestCORSUnescapedDot: a pattern written with its dots unescaped passes
// the site's name with a letter for the dot before its domain.
func TestCORSUnescapedDot(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("https://api.example.com/v1/me")
	unescaped := regexp.MustCompile(`^https://api.example.com$`)
	var hit string
	for _, o := range lookAlikes(u) {
		if unescaped.MatchString(o.origin) && o.origin != "https://api.example.com" {
			hit = o.origin
		}
	}
	if hit != "https://apixexample.com" {
		t.Errorf("unescaped dot: %q", hit)
	}
}
