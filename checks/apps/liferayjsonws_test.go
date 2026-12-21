package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var liferayTestValue = regexp.MustCompile(`"userOverridesAsString":"(HexAsciiSerializedMap:[^"]*)"`)

// TestLiferayJSONWS: a Liferay whose JSONWS builds the named class (c3p0's
// parse error names the marker) is reported; one refusing the class, or a
// site that isn't Liferay, isn't.
func TestLiferayJSONWS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		liferay, builds bool
		want            bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"not liferay", false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.liferay {
				w.Header().Set("Liferay-Portal", "Liferay Community Edition Portal 7.2.0 CE GA1")
			}
			if r.URL.Path != "/api/jsonws/invoke" {
				fmt.Fprint(w, "<html>home</html>")
				return
			}
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), "%2BdefaultData:com.mchange.v2.c3p0.WrapperConnectionPoolDataSource=") {
				t.Errorf("%s: body %s", c.name, b)
			}
			v, _ := url.QueryUnescape(string(b[strings.Index(string(b), "WrapperConnectionPoolDataSource=")+32:]))
			if m := liferayTestValue.FindStringSubmatch(v); m != nil && c.builds {
				fmt.Fprintf(w, `{"exception":"<--- java.beans.PropertyVetoException: Failed to parse stringified userOverrides. %s"}`, m[1])
				return
			}
			fmt.Fprint(w, `{"exception":"com.mchange.v2.c3p0.WrapperConnectionPoolDataSource is not allowed to be instantiated"}`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, LiferayJSONWS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleLiferayJSONWS)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
