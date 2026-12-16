package web

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// downgrader is an HTTP/2 front end that forwards each request as HTTP/1.1
// on one back-end connection it keeps open, as load balancers do. mode
// says what it does with transfer-encoding: "pass" (H2.TE), "refuse"
// (resets the stream, as RFC 9113 asks), or "strip" (drops it and sends
// Content-Length). Each sets Content-Length from the body it got, except
// "cl", which strips transfer-encoding but passes the client's
// content-length on unchecked (H2.CL, as Varnish did before 6.6.1).
func downgrader(t *testing.T, mode string, backend string) string {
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
	var mu sync.Mutex
	var bc net.Conn
	var br *bufio.Reader
	forward := func(method, path string, hdrs []hpack.HeaderField, body []byte) (int, []byte) {
		mu.Lock()
		defer mu.Unlock()
		if bc == nil {
			c, err := net.Dial("tcp", backend)
			if err != nil {
				return 502, nil
			}
			bc, br = c, bufio.NewReader(c)
		}
		var req bytes.Buffer
		fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: backend\r\n", method, path)
		te, cl := false, false
		for _, h := range hdrs {
			switch h.Name {
			case "transfer-encoding":
				if mode == "strip" || mode == "cl" {
					continue
				}
				te = true
			case "content-length":
				if mode != "cl" {
					continue
				}
				cl = true
			}
			fmt.Fprintf(&req, "%s: %s\r\n", h.Name, h.Value)
		}
		if !te && !cl && len(body) > 0 {
			fmt.Fprintf(&req, "Content-Length: %d\r\n", len(body))
		}
		req.WriteString("\r\n")
		_, _ = req.Write(body)
		_ = bc.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := bc.Write(req.Bytes()); err != nil {
			_ = bc.Close()
			bc = nil
			return 502, nil
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			_ = bc.Close()
			bc = nil
			return 504, nil
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, b
	}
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
				fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
				fr.MaxHeaderListSize = 1 << 20
				_ = fr.WriteSettings()
				var method, path string
				var hdrs []hpack.HeaderField
				var body []byte
				var wmu sync.Mutex
				respond := func(id uint32, status int, b []byte) {
					wmu.Lock()
					defer wmu.Unlock()
					var blk bytes.Buffer
					enc := hpack.NewEncoder(&blk)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
					_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: blk.Bytes(), EndHeaders: true, EndStream: len(b) == 0})
					if len(b) > 0 {
						_ = fr.WriteData(id, true, b)
					}
				}
				dispatch := func(id uint32) {
					for _, h := range hdrs {
						if h.Name == "transfer-encoding" && mode == "refuse" {
							_ = fr.WriteRSTStream(id, http2.ErrCodeProtocol)
							return
						}
					}
					st, b := forward(method, path, hdrs, body)
					respond(id, st, b)
				}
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
					case *http2.MetaHeadersFrame:
						method, path, hdrs, body = "", "", nil, nil
						for _, h := range f.Fields {
							switch h.Name {
							case ":method":
								method = h.Value
							case ":path":
								path = h.Value
							case ":authority", ":scheme":
							default:
								hdrs = append(hdrs, h)
							}
						}
						if f.StreamEnded() {
							dispatch(f.StreamID)
						}
					case *http2.DataFrame:
						body = append(body, f.Data()...)
						if f.StreamEnded() {
							dispatch(f.StreamID)
						}
					}
				}
			}(c)
		}
	}()
	return "https://" + ln.Addr().String() + "/"
}

func TestH2Smuggling(t *testing.T) { //nolint:paralleltest // sets the timing
	old := []time.Duration{h2SmuggleWait, h2SmuggleSlow, h2SmuggleFast}
	oldRepeats := h2SmuggleRepeats
	h2SmuggleWait, h2SmuggleSlow, h2SmuggleFast, h2SmuggleRepeats = 3*time.Second, time.Second, 700*time.Millisecond, 1
	oldPause := h2SmugglePause
	h2SmugglePause = 0
	t.Cleanup(func() {
		h2SmuggleWait, h2SmuggleSlow, h2SmuggleFast, h2SmuggleRepeats = old[0], old[1], old[2], oldRepeats
		h2SmugglePause = oldPause
	})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/" {
			fmt.Fprint(w, "home")
			return
		}
		http.Error(w, "not found: "+r.URL.Path, http.StatusNotFound)
	}))
	defer backend.Close()
	addr := strings.TrimPrefix(backend.URL, "http://")
	for _, c := range []struct {
		mode string
		want string // the technique found, certain; "" for none
	}{{"pass", "H2.TE"}, {"cl", "H2.CL"}, {"refuse", ""}, {"strip", ""}} {
		t.Run(c.mode, func(t *testing.T) {
			url := downgrader(t, c.mode, addr)
			rep := enginetest.Run(t, url, engine.Dangerous, HTTP2{}, H2Smuggling{})
			fs := enginetest.Find(rep, ruleSmuggling)
			if c.want == "" {
				if len(fs) != 0 {
					t.Fatalf("%+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].Confidence != finding.ConfidenceCertain || fs[0].Evidence.Data["technique"] != c.want {
				t.Fatalf("%+v", fs)
			}
			t.Logf("confirmed: %s", fs[0].Evidence.Data["confirmed"])
		})
	}
}
