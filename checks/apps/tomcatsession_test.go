package apps

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// javaSession is what Java's ObjectOutputStream writes for the same
// objects: Long, Long, Integer 60, Boolean.FALSE, Boolean.TRUE, Long,
// ".ywtest", Integer 0.
const javaSession = "aced00057372000e6a6176612e6c616e672e4c6f6e673b8be490cc8f23df0200014a000576616c7565787200106a6176612e6c616e" +
	"672e4e756d62657286ac951d0b94e08b02000078700000018bcfe5687b7371007e00000000018bcfe5687b737200116a6176612e6c616e672e49" +
	"6e746567657212e2a0a4f781873802000149000576616c75657871007e00010000003c737200116a6176612e6c616e672e426f6f6c65616ecd20" +
	"7280d59cfaee0200015a000576616c75657870007371007e0006017371007e00000000018bcfe5687b7400072e7977746573747371007e000400000000"

func TestTomcatSessionBytes(t *testing.T) {
	got := hex.EncodeToString(tomcatSession(".ywtest", time.UnixMilli(1700000000123), 60))
	if got != javaSession {
		t.Errorf("serialized session differs from Java's:\n got %s\nwant %s", got, javaSession)
	}
}

// fakeTomcat simulates CVE-2025-24813's conditions: a partial PUT writes
// its body to "<path with / as .>.session" (only when vulnerable), and a
// request whose JSESSIONID names a written, well-formed session gets no new
// session cookie. Without the flaw, PUT is refused or writes nothing.
type fakeTomcat struct {
	vulnerable bool
	mu         sync.Mutex
	files      map[string][]byte
	deletes    int
}

func (f *fakeTomcat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		if f.vulnerable && r.Header.Get("Content-Range") != "" {
			f.files[strings.ReplaceAll(r.URL.Path, "/", ".")] = body
		}
		w.WriteHeader(http.StatusConflict) // the directory doesn't exist
		return
	case http.MethodDelete:
		f.deletes++
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	loaded := false
	if c, err := r.Cookie("JSESSIONID"); err == nil {
		data, ok := f.files[c.Value+".session"]
		loaded = ok && bytes.HasPrefix(data, []byte{0xac, 0xed, 0x00, 0x05}) && bytes.Contains(data, []byte(c.Value))
	}
	if !loaded {
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: strconv.FormatInt(time.Now().UnixNano(), 16), Path: "/", HttpOnly: true}) //nolint:gosec // a test server
	}
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, "<html><body><h1>Shop</h1><p>Items in your cart: 0</p></body></html>")
}

func TestTomcatPartialPUT(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint("vulnerable=", vulnerable), func(t *testing.T) {
			ft := &fakeTomcat{vulnerable: vulnerable, files: map[string][]byte{}}
			srv := httptest.NewServer(ft)
			t.Cleanup(srv.Close)
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive,
				engine.Settings{Assume: []string{"language:java"}},
				recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, TomcatPartialPUT{})
			var found int
			for _, f := range rep.Findings {
				if f.RuleID == ruleTomcatPartialPUT {
					found++
					if !strings.HasPrefix(f.Evidence.Data["session_id"], ".yw") {
						t.Errorf("evidence %v", f.Evidence.Data)
					}
				}
			}
			if want := map[bool]int{true: 1, false: 0}[vulnerable]; found != want {
				t.Errorf("found %d, want %d", found, want)
			}
			if ft.deletes != 0 {
				t.Errorf("DELETE sent for a PUT the server refused (%d)", ft.deletes)
			}
		})
	}
}
