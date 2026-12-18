package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var scgProduct = regexp.MustCompile(`multiplyExact\((\d+),(\d+)\)`)

// scgSite is the gateway actuator; vulnerable evaluates the SpEL. It
// counts the routes left at the end.
type scgSite struct {
	vulnerable bool
	mu         sync.Mutex
	routes     map[string]string // id -> its filter, as read back
}

func (s *scgSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/actuator/gateway/routes":
		fmt.Fprint(w, `[{"route_id":"index"}]`)
	case r.URL.Path == "/actuator/gateway/refresh":
	case strings.HasPrefix(r.URL.Path, "/actuator/gateway/routes/"):
		id := strings.TrimPrefix(r.URL.Path, "/actuator/gateway/routes/")
		switch r.Method {
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			var route struct {
				Filters []struct{ Args map[string]string } `json:"filters"`
			}
			_ = json.Unmarshal(b, &route)
			v := route.Filters[0].Args["value"]
			if m := scgProduct.FindStringSubmatch(v); s.vulnerable && m != nil {
				a, _ := strconv.Atoi(m[1])
				c, _ := strconv.Atoi(m[2])
				v = strconv.Itoa(a * c)
			}
			s.routes[id] = v
		case http.MethodDelete:
			delete(s.routes, id)
		default:
			if v, ok := s.routes[id]; ok && s.vulnerable {
				fmt.Fprintf(w, `{"route_id":%q,"filters":["[[AddResponseHeader X-Yawast = '%s'], order = 1]"]}`, id, v)
				return
			}
			http.NotFound(w, r)
		}
	default:
		fmt.Fprint(w, "<html>gateway</html>")
	}
}

func TestSpringCloudGateway(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		vulnerable bool
		level      engine.Intrusiveness
		want       bool
	}{{true, engine.Dangerous, true}, {true, engine.Safe, false}, {false, engine.Dangerous, false}} {
		site := &scgSite{vulnerable: tt.vulnerable, routes: map[string]string{}}
		srv := httptest.NewServer(site)
		rep := enginetest.Run(t, srv.URL+"/", tt.level, recon.Root{}, SpringCloudGateway{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleSCGSpEL
		if got != tt.want || len(site.routes) != 0 {
			t.Errorf("vulnerable %v level %v: %v, routes left %v", tt.vulnerable, tt.level, rep.Findings, site.routes)
		}
	}
}
