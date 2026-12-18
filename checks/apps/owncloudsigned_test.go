package apps

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// owncloudSignedSite is ownCloud at version; vulnerable verifies a
// pre-signed URL against an empty key, as ownCloud does.
func owncloudSignedSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/status.php":
			fmt.Fprintf(w, `{"installed":true,"versionstring":%q,"productname":"ownCloud"}`, version)
		case strings.HasPrefix(r.URL.Path, "/remote.php/dav/files/") && r.Method == "PROPFIND":
			q := r.URL.Query()
			raw := r.URL.RawQuery
			if i := strings.Index(raw, "&OC-Signature="); i >= 0 && vulnerable {
				signed := "http://" + r.Host + r.URL.Path + "?" + raw[:i]
				key, _ := pbkdf2.Key(sha512.New, signed, nil, 1, 32)
				if hex.EncodeToString(key) == q.Get("OC-Signature") && q.Get("OC-Algo") == "PBKDF2/1-SHA512" {
					w.WriteHeader(http.StatusMultiStatus)
					fmt.Fprint(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"></d:multistatus>`)
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `<d:error xmlns:d="DAV:"><s:exception>Sabre\DAV\Exception\NotAuthenticated</s:exception></d:error>`)
		default:
			fmt.Fprint(w, "<html>ownCloud</html>")
		}
	})
}

func TestOwnCloudSignedURL(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version          string
		vulnerable, want bool
	}{
		{"10.12.1", true, true}, {"10.12.1", false, false}, {"10.13.4", true, false}, {"10.5.0", true, false},
	} {
		srv := httptest.NewServer(owncloudSignedSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, OwnCloudSignedURL{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleOwnCloudSignedURL
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
