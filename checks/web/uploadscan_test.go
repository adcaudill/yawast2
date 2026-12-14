package web

import (
	"bytes"
	"encoding/json"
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
)

// TestUploadScan: a form that stores the EICAR file and serves it back is
// reported, one whose scanner refuses it isn't; the file's bytes are never
// in the report; and the check runs only when enabled.
func TestUploadScan(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	files := map[string][]byte{}
	file := eicar()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/open">o</a> <a href="/scanned">s</a>`)
	})
	for _, path := range []string{"/open", "/scanned"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				fmt.Fprintf(w, `<html><body><form method="post" action="%s" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form></body></html>`, path)
				return
			}
			f, h, err := r.FormFile("file")
			if err != nil {
				http.Error(w, "no file", http.StatusBadRequest)
				return
			}
			b, _ := io.ReadAll(f)
			if path == "/scanned" && bytes.Contains(b, file[28:63]) {
				http.Error(w, "the file contains a virus and was refused", http.StatusUnprocessableEntity)
				return
			}
			mu.Lock()
			files[h.Filename] = b
			mu.Unlock()
			fmt.Fprintf(w, `<html><body><a href="/files/%s">uploaded</a></body></html>`, h.Filename)
		})
	}
	mux.HandleFunc("/files/{name}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b, ok := files[r.PathValue("name")]
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, UploadScan{})
	fs := enginetest.Find(rep, ruleUploadNoScan)
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/open") || fs[0].Evidence.Data["stored_at"] == "" {
		t.Fatalf("%+v", fs)
	}
	out, _ := json.Marshal(rep)
	if bytes.Contains(out, file[28:63]) {
		t.Error("the report holds the EICAR file")
	}
	run, _, err := engine.Selection{MaxIntrusiveness: engine.Intrusive}.Select([]engine.Check{UploadScan{}})
	if err != nil || len(run) != 0 {
		t.Errorf("selected without being enabled: %v %v", run, err)
	}
}
