package apps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// jenkinsCLISite is Jenkins's full-duplex CLI: the download side waits for
// its session's upload, then answers who-am-i's argument, expanded
// (vulnerable: "@/proc/sys/kernel/ostype" read as "Linux") or not.
func jenkinsCLISite(vulnerable bool) http.Handler {
	var mu sync.Mutex
	args := map[string]chan string{}
	ch := func(s string) chan string {
		mu.Lock()
		defer mu.Unlock()
		if args[s] == nil {
			args[s] = make(chan string, 1)
		}
		return args[s]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Jenkins", "2.441")
		if r.URL.Path != "/cli" {
			fmt.Fprint(w, "<html>Jenkins</html>")
			return
		}
		s := r.Header.Get("Session")
		switch r.Header.Get("Side") {
		case "upload":
			b, _ := io.ReadAll(r.Body)
			arg := ""
			for len(b) >= 5 { // frames: length, op, data
				n := int(binary.BigEndian.Uint32(b))
				if b[4] == 0 && len(b) >= 5+n && n >= 2 { // ARG
					arg = string(b[7 : 5+n])
				}
				b = b[min(len(b), 5+n):]
			}
			ch(s) <- arg
		case "download":
			arg := <-ch(s)
			if vulnerable && arg == "@/proc/sys/kernel/ostype" {
				arg = "Linux"
			}
			var out bytes.Buffer
			msg := "ERROR: No argument is allowed: " + arg + "\n"
			_ = binary.Write(&out, binary.BigEndian, uint32(len(msg))) //nolint:gosec // a short test message
			out.WriteByte(8)
			out.WriteString(msg)
			_, _ = w.Write(out.Bytes())
		}
	})
}

func TestJenkinsCLI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(jenkinsCLISite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JenkinsCLI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleJenkinsCLI
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
