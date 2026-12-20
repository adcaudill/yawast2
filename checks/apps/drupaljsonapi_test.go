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

// TestDrupalJSONAPI: a Drupal on PostgreSQL whose JSON:API puts a filter
// value's key into the SQL (PDO's error shows it) is reported; one that
// renumbers the keys isn't; a site without JSON:API isn't asked.
func TestDrupalJSONAPI(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name           string
		jsonapi, keyed bool
		want           bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"no jsonapi", false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/jsonapi" && c.jsonapi:
				fmt.Fprint(w, `{"links":{"self":{"href":"/jsonapi"},"node--article":{"href":"/jsonapi/node/article"}}}`)
			case r.URL.Path == "/jsonapi/node/article" && c.jsonapi:
				for k := range r.URL.Query() {
					if key, ok := strings.CutPrefix(k, "filter[yw][condition][value]["); ok && c.keyed && strings.Contains(key, ")") {
						key = strings.TrimSuffix(key, "]")
						w.WriteHeader(http.StatusInternalServerError)
						fmt.Fprintf(w, `{"errors":[{"detail":"SQLSTATE[HY093]: Invalid parameter number: ... LOWER(:node_field_data_title_%s)"}]}`, key)
						return
					}
				}
				fmt.Fprint(w, `{"data":[]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, DrupalJSONAPI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDrupalJSONAPI)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}

// TestDrupalJSONAPIAccess: a Drupal whose JSON:API takes a filter path
// through a reference's meta property is CVE-2026-154269; one refusing it
// ("Invalid nested filtering") isn't.
func TestDrupalJSONAPIAccess(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/jsonapi":
				fmt.Fprint(w, `{"links":{"node--article":{"href":"/jsonapi/node/article"}}}`)
			case "/jsonapi/node/article":
				if strings.Contains(r.URL.Query().Get("filter[yw][condition][path]"), ".meta.") && !vulnerable {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"errors":[{"detail":"Invalid nested filtering. The property ..."}]}`)
					return
				}
				fmt.Fprint(w, `{"data":[]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, DrupalJSONAPI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDrupalJSONAPIAccess)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
