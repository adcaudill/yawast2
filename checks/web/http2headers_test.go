package web

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// laxH2 is an HTTP/2 server that answers every request 200, whatever its
// header fields, and sends connection: keep-alive in its responses.
func laxH2(t *testing.T) string {
	t.Helper()
	certSrv := httptest.NewUnstartedServer(nil)
	certSrv.StartTLS()
	cfg := certSrv.TLS.Clone()
	certSrv.Close()
	cfg.NextProtos = []string{"h2"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := io.ReadFull(c, make([]byte, len(preface24))); err != nil {
					return
				}
				fr := http2.NewFramer(c, c)
				_ = fr.WriteSettings()
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						return
					}
					switch f := f.(type) {
					case *http2.SettingsFrame:
						if !f.IsAck() {
							_ = fr.WriteSettingsAck()
						}
					case *http2.HeadersFrame:
						var b strings.Builder
						enc := hpack.NewEncoder(&b)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
						_ = enc.WriteField(hpack.HeaderField{Name: "connection", Value: "keep-alive"})
						_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: []byte(b.String()),
							EndStream: true, EndHeaders: true})
					}
				}
			}(c)
		}
	}()
	return "https://" + ln.Addr().String() + "/"
}

const preface24 = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func TestHTTP2Headers(t *testing.T) {
	t.Parallel()
	// Go's server refuses both kinds of malformed request.
	strict := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	strict.EnableHTTP2 = true
	strict.StartTLS()
	defer strict.Close()
	for _, c := range []struct {
		name, url, want string
	}{
		{"lax", laxH2(t), ruleH2ConnAccepted + " " + ruleH2ConnSent + " " + ruleH2CRLF},
		{"strict", strict.URL + "/", ""},
	} {
		rep := enginetest.Run(t, c.url, engine.Safe, HTTP2{}, HTTP2Headers{})
		var got []string
		for _, f := range rep.Findings {
			if strings.HasPrefix(f.RuleID, "http.http2.") && f.RuleID != ruleHTTP2Hidden {
				got = append(got, f.RuleID)
			}
		}
		if obs := enginetest.Observations(rep, "http2"); len(obs) != 1 || obs[0].Value != "offered (ALPN)" {
			t.Errorf("%s: HTTP/2 not offered, so nothing was tested: %+v", c.name, obs)
		}
		sort.Strings(got)
		want := strings.Fields(c.want)
		sort.Strings(want)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: got %v, want %v", c.name, got, want)
		}
	}
}
