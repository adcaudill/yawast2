package apps

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestDLinkNAS: messagebus let in without a password, and its command run,
// are each reported; a page that lets anyone in, or nobody, isn't.
func TestDLinkNAS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		users      string // who is let in: "" nobody, "*" anyone
		runs       bool
		user, exec bool
	}{
		{"vulnerable", "messagebus", true, true, true},
		{"account only", "messagebus", false, true, false},
		{"fixed", "", false, false, false},
		{"anyone", "*", false, false, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><script src="/web/function/rc4.js"></script></html>`)
			case dlinkNASPage:
				if c.users != "*" && q.Get("user") != c.users {
					fmt.Fprint(w, "<config><nas_sharing><auth_state>0</auth_state></nas_sharing></config>")
					return
				}
				command, _ := base64.StdEncoding.DecodeString(q.Get("system"))
				if words := strings.Split(string(command), "\t"); c.runs && len(words) == 4 && words[0] == "expr" && words[2] == "+" {
					x, _ := strconv.Atoi(words[1])
					y, _ := strconv.Atoi(words[3])
					fmt.Fprintln(w, x+y)
				}
				fmt.Fprint(w, "<config><nas_sharing><auth_state>1</auth_state></nas_sharing></config>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DLinkNAS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDLinkNASUser)) == 1; got != c.user {
			t.Errorf("%s: account reported %v", c.name, got)
		}
		if got := len(enginetest.Find(rep, ruleDLinkNASExec)) == 1; got != c.exec {
			t.Errorf("%s: command reported %v", c.name, got)
		}
	}
}
