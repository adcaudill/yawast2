package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var bitbucketTestSleep = regexp.MustCompile(`--exec=sleep (\d+) #`)

// bitbucketSite lists a public repository when public is set; vulnerable
// splits the archive's prefix at its NUL bytes and runs --exec's sleep.
func bitbucketSite(public, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/api/latest/repos":
			if !public {
				fmt.Fprint(w, `{"size":0,"values":[]}`)
				return
			}
			fmt.Fprint(w, `{"size":1,"values":[{"slug":"pub","project":{"key":"LAB"}}]}`)
		case strings.HasSuffix(r.URL.Path, "/archive"):
			prefix := r.URL.Query().Get("prefix")
			if vulnerable && strings.Contains(prefix, "\x00") {
				if m := bitbucketTestSleep.FindStringSubmatch(strings.ReplaceAll(prefix, "\x00", " ")); m != nil {
					secs, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(secs) * time.Second)
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errors":[{"message":"git archive exited with code 128"}]}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestBitbucket(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ public, vulnerable, want bool }{
		{true, true, true},
		{true, false, false},
		{false, true, false}, // no public repository to archive
	} {
		srv := httptest.NewServer(bitbucketSite(tt.public, tt.vulnerable))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, Bitbucket{})
		srv.Close()
		if got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleBitbucketArchive; got != tt.want {
			t.Errorf("public %v vulnerable %v: %v", tt.public, tt.vulnerable, rep.Findings)
		}
	}
}
