package web

import (
	"bytes"
	"fmt"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// phpBlock is what PHP strips when it runs a page: the tag and what's in it.
var phpBlock = regexp.MustCompile(`(?s)<\?php.*?\?>`)

// uploadApp stores uploads in memory and serves them at /files/<name>,
// running .php files (as PHP would, for a comment-only page: the block
// goes). Forms:
//
//	/open      keeps the name, answers with a link
//	/renamed   stores images only, under a name of its own, answers JSON
//	/download  keeps the name, serves every file as an attachment
//	/closed    refuses everything
func uploadApp(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	files := map[string][]byte{}
	attachment := map[string]bool{}
	n := 0
	form := func(w http.ResponseWriter, action string) {
		fmt.Fprintf(w, `<html><body><form method="post" action="%s" enctype="multipart/form-data">`+
			`<input name="caption"><input type="file" name="file" accept="image/*"><button>Upload</button></form></body></html>`, action)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/open">o</a><a href="/renamed">r</a><a href="/download">d</a><a href="/closed">c</a>`)
	})
	read := func(r *http.Request) (string, string, []byte, bool) {
		f, h, err := r.FormFile("file")
		if err != nil {
			return "", "", nil, false
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		if r.FormValue("caption") == "" {
			t.Error("the caption wasn't filled")
		}
		return h.Filename, h.Header.Get("Content-Type"), b, true
	}
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			form(w, "/open")
			return
		}
		name, _, b, ok := read(r)
		if !ok {
			http.Error(w, "no file", 400)
			return
		}
		mu.Lock()
		files[name] = b
		mu.Unlock()
		fmt.Fprintf(w, `<p>Uploaded <a href="/files/%s">%s</a></p>`, name, name)
	})
	mux.HandleFunc("/renamed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			form(w, "/renamed")
			return
		}
		_, ctype, b, ok := read(r)
		if !ok || !strings.HasPrefix(ctype, "image/") || !strings.HasPrefix(string(b), "GIF89a") {
			http.Error(w, `{"error":"images only"}`, 400)
			return
		}
		mu.Lock()
		n++
		name := fmt.Sprintf("img%04d.gif", n)
		files[name] = b
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"url": "/files/%s"}`, name)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			form(w, "/download")
			return
		}
		name, _, b, ok := read(r)
		if !ok || strings.Contains(name, ".php") {
			http.Error(w, "no", 400)
			return
		}
		mu.Lock()
		files[name], attachment[name] = b, true
		mu.Unlock()
		fmt.Fprintf(w, `<p>Uploaded <a href="/files/%s">%s</a></p>`, name, name)
	})
	mux.HandleFunc("/closed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			form(w, "/closed")
			return
		}
		http.Error(w, "uploads are closed", http.StatusForbidden)
	})
	mux.HandleFunc("/files/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		mu.Lock()
		b, ok := files[name]
		att := attachment[name]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(name, ".php"):
			w.Header().Set("Content-Type", "text/html")
			b = phpBlock.ReplaceAll(b, nil)
		case strings.HasSuffix(name, ".html"):
			w.Header().Set("Content-Type", "text/html")
		case strings.HasSuffix(name, ".svg"):
			w.Header().Set("Content-Type", "image/svg+xml")
		case strings.HasSuffix(name, ".gif"):
			w.Header().Set("Content-Type", "image/gif")
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		if att {
			w.Header().Set("Content-Disposition", "attachment")
		}
		_, _ = w.Write(b)
	})
	return httptest.NewServer(mux)
}

func TestUpload(t *testing.T) {
	t.Parallel()
	srv := uploadApp(t)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, Upload{})
	got := map[string][]string{}
	for _, f := range rep.Findings {
		path := strings.TrimPrefix(f.Location.URL, srv.URL)
		what := f.RuleID
		if l := f.Evidence.Data["language"]; l != "" {
			what += " " + l + " " + f.Evidence.Data["extension"]
		}
		got[path] = append(got[path], what)
		if (f.Confidence != finding.ConfidenceCertain && f.RuleID != ruleUploadMetadata) || f.Evidence.Data["stored_at"] == "" {
			t.Errorf("%s %s: %s, stored at %q", path, f.RuleID, f.Confidence, f.Evidence.Data["stored_at"])
		}
	}
	want := map[string]string{
		"/open":     "http.upload.active-content, http.upload.anonymous, http.upload.executed PHP .php, http.upload.metadata-kept",
		"/renamed":  "http.upload.anonymous",
		"/download": "http.upload.anonymous, http.upload.metadata-kept",
	}
	for p, w := range want {
		sort.Strings(got[p])
		if g := strings.Join(got[p], ", "); g != w {
			t.Errorf("%s: %s, want %s", p, g, w)
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			t.Errorf("unexpected: %s %v", p, got[p])
		}
	}
	noted := false
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			noted = noted || (strings.Contains(n, "remove them:") && strings.Contains(n, "/files/yawast-"))
		}
	}
	if !noted {
		t.Error("the uploaded files aren't listed for removal")
	}
}

// TestUploadLevel: uploads write to the target, so the check is selected
// only at --level intrusive.
func TestUploadLevel(t *testing.T) {
	t.Parallel()
	if l := (Upload{}).Meta().Intrusiveness; l != engine.Intrusive {
		t.Errorf("intrusiveness %s", l)
	}
}

func TestNoScript(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		csp  string
		want bool
	}{
		{"", false},
		{"sandbox", true},
		{"sandbox allow-scripts", false},
		{"default-src 'none'", true},
		{"default-src 'none'; script-src 'self'", false},
		{"script-src 'none'", true},
		{"default-src 'self'", false},
	} {
		h := http.Header{}
		if tt.csp != "" {
			h.Set("Content-Security-Policy", tt.csp)
		}
		ex := &httpx.Exchange{Response: &http.Response{Header: h}}
		if got := noScript(ex); got != tt.want {
			t.Errorf("%q: %v", tt.csp, got)
		}
	}
}

// TestJPEGWithExif: the test JPEG still decodes, and holds its marker in an
// EXIF segment.
func TestJPEGWithExif(t *testing.T) {
	t.Parallel()
	b := jpegWithExif("ywmarker")
	if _, err := jpeg.Decode(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("Exif\x00\x00")) || !bytes.Contains(b, []byte("ywmarker\x00")) {
		t.Errorf("% x", b[:64])
	}
}
