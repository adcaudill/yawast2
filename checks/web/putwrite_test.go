package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// fakeDAV stores PUTs under prefix (all paths, for "/"), serves them, and
// deletes them unless noDelete; elsewhere PUT is answered as mode says:
// "405", "created" (201, nothing stored), or "echo" (the body back).
type fakeDAV struct {
	prefix, mode string
	noDelete     bool
	mu           sync.Mutex
	files        map[string]string
}

func (f *fakeDAV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writable := strings.HasPrefix(r.URL.Path, f.prefix)
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		switch {
		case writable:
			f.files[r.URL.Path] = string(b)
			w.WriteHeader(http.StatusCreated)
		case f.mode == "created":
			w.WriteHeader(http.StatusCreated)
		case f.mode == "echo":
			_, _ = w.Write(b)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case http.MethodDelete:
		if _, ok := f.files[r.URL.Path]; ok && !f.noDelete {
			delete(f.files, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	default:
		if b, ok := f.files[r.URL.Path]; ok {
			_, _ = w.Write([]byte(b))
			return
		}
		if f.mode == "created" || r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><a href="/uploads/readme.txt">readme</a> <a href="/docs/a/guide.txt">guide</a></body></html>`)
			return
		}
		if r.URL.Path == "/uploads/readme.txt" || r.URL.Path == "/docs/a/guide.txt" {
			fmt.Fprint(w, "text")
			return
		}
		http.NotFound(w, r)
	}
}

func TestPutWrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		dav  *fakeDAV
		want string
	}{
		{"writable subdirectory", &fakeDAV{prefix: "/uploads/"}, "[/uploads/]"},
		{"writable everywhere: reported once", &fakeDAV{prefix: "/"}, "[/]"},
		{"201, nothing stored", &fakeDAV{prefix: "/nowhere/", mode: "created"}, "[]"},
		{"the body echoed", &fakeDAV{prefix: "/nowhere/", mode: "echo"}, "[]"},
		{"read-only", &fakeDAV{prefix: "/nowhere/"}, "[]"},
		{"DELETE refused", &fakeDAV{prefix: "/uploads/", noDelete: true}, "[/uploads/]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.dav.files = map[string]string{}
			srv := httptest.NewServer(tt.dav)
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, PutWrite{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == rulePutWritable {
					got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL))
				}
			}
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got %v, want %s", got, tt.want)
			}
			tt.dav.mu.Lock()
			defer tt.dav.mu.Unlock()
			if left := len(tt.dav.files); left != 0 && !tt.dav.noDelete {
				t.Errorf("files left: %v", tt.dav.files)
			}
			if tt.dav.noDelete && !strings.Contains(strings.Join(noteTexts(rep), " "), "not its deletion") {
				t.Errorf("no note for the file left: %v", noteTexts(rep))
			}
		})
	}
}

// noteTexts are the notes of every check in the report.
func noteTexts(rep *finding.Report) []string {
	var out []string
	for _, c := range rep.Checks {
		out = append(out, c.Notes...)
	}
	return out
}
