package apps

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var exceptionURL = regexp.MustCompile(`http://[^\x00-\x20]+`)

// fakeBroker greets with a WireFormatInfo naming version, and (vulnerable)
// "fetches" the URL an ExceptionResponse names: a hit on the OOB server.
func fakeBroker(t *testing.T, version string, vulnerable bool, hit func(string)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			info := append([]byte{1}, "ActiveMQ"...)
			info = append(info, 0, 0, 0, 12, 1)
			info = append(info, "ProviderVersion\x09\x00"...)
			info = append(append(info, byte(len(version))), version...)    //nolint:gosec // a short version string
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(info))) //nolint:gosec // a short test frame
			_, _ = c.Write(append(frame, info...))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			b, _ := io.ReadAll(c)
			if m := exceptionURL.Find(b); vulnerable && m != nil && bytes.Contains(b, []byte("ClassPathXmlApplicationContext")) {
				hit(string(m))
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestActiveMQ(t *testing.T) {
	old := openWirePort
	t.Cleanup(func() { openWirePort = old })
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `basic realm="ActiveMQRealm"`)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "<html>401</html>")
	}))
	defer console.Close()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		oob        bool
		want       string
	}{
		{"5.17.3", true, false, "firm"},
		{"5.17.3", true, true, "certain"},
		{"6.1.1", false, true, ""},
		{"6.1.1", false, false, ""},
	} {
		oobSrv := oobtest.New()
		openWirePort = fakeBroker(t, tt.version, tt.vulnerable, func(u string) { oobSrv.HitAll(u, "http", "192.0.2.50") })
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, console.URL+"/", engine.Safe, settings, recon.Root{}, ActiveMQ{})
		oobSrv.Close()
		got := ""
		for _, f := range rep.Findings {
			if f.RuleID == ruleActiveMQ {
				got = f.Confidence.String()
			}
		}
		if got != tt.want {
			t.Errorf("%s, --oob %v: %q, want %q", tt.version, tt.oob, got, tt.want)
		}
	}
}
