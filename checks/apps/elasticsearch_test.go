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
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var esProduct = regexp.MustCompile(`^(\d+)\*(\d+)$`)

// esSite is Elasticsearch 1.x with one document: MVEL on (mvel), the
// Groovy sandbox escapable (groovy), or neither.
func esSite(mvel, groovy bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `{"status":200,"tagline":"You Know, for Search"}`)
		case r.URL.Path == "/_search" && r.Method == http.MethodGet:
			fmt.Fprint(w, `{"hits":{"hits":[{"_id":"1"}]}}`)
		case r.URL.Path == "/_search":
			b, _ := io.ReadAll(r.Body)
			var q struct {
				ScriptFields map[string]struct{ Lang, Script string } `json:"script_fields"`
			}
			_ = json.Unmarshal(b, &q)
			s := q.ScriptFields["yawast"]
			var v any
			if m := esProduct.FindStringSubmatch(s.Script); mvel && s.Lang == "mvel" && m != nil {
				a, _ := strconv.Atoi(m[1])
				c, _ := strconv.Atoi(m[2])
				v = a * c
			} else if groovy && s.Lang == "groovy" && strings.Contains(s.Script, "forName") {
				v = strings.Split(s.Script, `"`)[1] + "en_US"
			}
			if v == nil {
				fmt.Fprint(w, `{"_shards":{"failed":1},"hits":{"hits":[]}}`)
				return
			}
			out, _ := json.Marshal(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_id": "1", "fields": map[string]any{"yawast": []any{v}}}}}})
			_, _ = w.Write(out)
		}
	})
}

func TestElasticsearchScripting(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		mvel, groovy bool
		want         string
	}{{true, false, ruleESMVEL}, {false, true, ruleESGroovy}, {false, false, ""}} {
		srv := httptest.NewServer(esSite(tt.mvel, tt.groovy))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ElasticsearchScripting{})
		srv.Close()
		got := ""
		for _, f := range rep.Findings {
			got = f.RuleID
		}
		if got != tt.want {
			t.Errorf("mvel %v groovy %v: %q, want %q", tt.mvel, tt.groovy, got, tt.want)
		}
	}
}
