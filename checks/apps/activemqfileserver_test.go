package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestActiveMQFileserver: a console whose fileserver stores and serves a
// PUT file is reported, and the file is deleted; one refusing the PUT
// isn't.
func TestActiveMQFileserver(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		vulnerable bool
		level      engine.Intrusiveness
		want       bool
	}{
		{"vulnerable", true, engine.Intrusive, true},
		{"fixed", false, engine.Intrusive, false},
	} {
		var mu sync.Mutex
		files := map[string]string{}
		puts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.URL.Path == "/" {
				fmt.Fprint(w, "<html><title>Apache ActiveMQ</title></html>")
				return
			}
			if !c.vulnerable || !strings.HasPrefix(r.URL.Path, "/fileserver/") {
				http.NotFound(w, r)
				return
			}
			switch r.Method {
			case http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				files[r.URL.Path] = string(b)
				puts++
				w.WriteHeader(http.StatusNoContent)
			case http.MethodDelete:
				delete(files, r.URL.Path)
				w.WriteHeader(http.StatusNoContent)
			default:
				if b, ok := files[r.URL.Path]; ok {
					fmt.Fprint(w, b)
					return
				}
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", c.level, ActiveMQFileserver{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleActiveMQFileserver)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
		if len(files) != 0 {
			t.Errorf("%s: files left %v", c.name, files)
		}
		if c.vulnerable && puts != 1 {
			t.Errorf("%s: %d files written", c.name, puts)
		}
	}
}
