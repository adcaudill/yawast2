package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// Cookies the frameworks' own libraries made with known keys (see
// internal/knownkeys's tests), and one with a key no list has.
var knownSecretCookies = map[string][]*http.Cookie{
	"express": {{Name: "connect.sid", Value: "s%3Aabc123XYZ.Hu%2B%2FQcWB2sbFKm1BJ0spZRaNyi%2BHb4YSoHWoi6o1Zbg"}},
	"keygrip": {{Name: "session", Value: "eyJhIjoxfQ=="}, {Name: "session.sig", Value: "UnrWFWXg_7LPJE9wHI-xkA0L-Sk"}},
	"laravel": {{Name: "XSRF-TOKEN", Value: "eyJpdiI6InZIUUdkMVVQS29tUlAyT0w0UGxaSUE9PSIsInZhbHVlIjoiYVc1aGVvb3I4KzNBVjd6UlJnYXBNVmVZc3B3ajN2eHdUR29hQ1VqaUMyOD0iLCJtYWMiOiI3MDZiY2RjODUzMDlmZDRjOTZlMzg0ZDQxNTdiYzVkMDk0NWI1NzUwNDhhOWI5NDc1ZmQyZWExOGUwM2ZlYjIxIiwidGFnIjoiIn0%3D"}},
	"rails":   {{Name: "_app_session", Value: "KLYgP0aOSRH9Sd7W1I2PDUzKhF0%3D--yoyouawDNWYruy9U--CvUT%2BIqBfgupJGlRyzteuA%3D%3D"}},
	"random":  {{Name: "connect.sid", Value: "s%3Aabc.qNmHCHsJwsJ8OI%2FYlUV7GWP3q9fQNmHCHsJwsJ8OI0w"}},
}

func TestKnownSecrets(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"express": ruleExpressSecret, "keygrip": ruleExpressSecret,
		"laravel": ruleLaravelKey, "rails": ruleRailsSecret, "random": ""} {
		cookies := knownSecretCookies[name]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, c := range cookies {
				w.Header().Add("Set-Cookie", c.Name+"="+c.Value+"; Path=/; HttpOnly")
			}
			fmt.Fprint(w, "<html><title>Shop</title></html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, KnownSecrets{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if (want == "" && len(got) != 0) || (want != "" && fmt.Sprint(got) != "["+want+"]") {
			t.Errorf("%s: %v, want %q", name, got, want)
		}
	}
}
