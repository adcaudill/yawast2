package apps

import (
	"crypto/sha1" //nolint:gosec // the WebSocket handshake's accept key
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestMarimo: a marimo asking for its token whose /terminal/ws opens and
// writes a prompt without it is reported; one refusing it (403), or that
// opens it but writes nothing, isn't.
func TestMarimo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		opens, talks bool
		want         bool
	}{{"vulnerable", true, true, true}, {"fixed", false, false, false}, {"silent", true, false, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth/login":
				fmt.Fprint(w, "<html><head><title>marimo</title></head></html>")
			case "/terminal/ws":
				if !c.opens {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				conn, brw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec
				_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
					base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
				_ = brw.Flush()
				if c.talks {
					// A short text frame: 26 bytes of payload, unmasked.
					_, _ = conn.Write(append([]byte{0x81, 26}, "root@notebook:/notebooks# "...))
				}
				time.Sleep(500 * time.Millisecond)
			default:
				http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Marimo{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleMarimoTerminal)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
