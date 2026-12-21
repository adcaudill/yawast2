package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGLPI: htmLawed's test page that calls the hook given (sprintf
// formats the text) is reported; one that doesn't exist isn't.
func TestGLPI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/"+htmlawedTest || !vulnerable {
				http.NotFound(w, r)
				return
			}
			// The page's session: started, then its ID regenerated.
			w.Header().Add("Set-Cookie", "sid=first; Path=/")
			w.Header().Add("Set-Cookie", "sid=s1; Path=/")
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `<html>htmLawed <input type="hidden" name="token" id="token" value="0123456789abcdef0123456789abcdef" /></html>`)
				return
			}
			_ = r.ParseForm()
			text := r.PostForm.Get("text")
			c, _ := r.Cookie("sid")
			if c != nil && c.Value == "s1" && r.PostForm.Get("sid") == "s1" && r.PostForm.Get("hhook") == "sprintf" {
				text = strings.ReplaceAll(text, "%%", "%")
			}
			fmt.Fprintf(w, "<html>htmLawed <textarea>%s</textarea><div>%s</div></html>", r.PostForm.Get("text"), text)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GLPI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGLPIHtmlawed)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
