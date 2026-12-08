package deser_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/deser"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestNoShiroOnPHP: an identified PHP site gets no rememberMe probes;
// --stack off sends them.
func TestNoShiroOnPHP(t *testing.T) {
	var shiro atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.2.7")
		if _, err := r.Cookie("rememberMe"); err == nil {
			shiro.Add(1)
		}
		fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, deser.Check{})
	if shiro.Load() != 0 {
		t.Errorf("%d rememberMe probes sent to a PHP site", shiro.Load())
	}
	if !strings.Contains(fmt.Sprint(rep.Checks), "skipped Apache Shiro's rememberMe probes") {
		t.Errorf("no note: %+v", rep.Checks)
	}
	enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Stack: "off"}, recon.Root{}, deser.Check{})
	if shiro.Load() == 0 {
		t.Error("--stack off sent no rememberMe probes")
	}
}
