package web

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image"
	_ "image/png" // DecodeConfig for the pixel limit
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// abuseSite is an upload form storing files under /files/, which extracts
// ZIPs to /files/<archive name>/. With safe, it refuses entries that escape
// that directory, symbolic links, archives expanding past 1 MiB, images
// over a million pixels, and uploads over 2 MiB; without, it takes all of
// it (a link is "followed" by serving a fake passwd file: nothing on disk is
// read or written).
func abuseSite(t *testing.T, safe bool) string {
	t.Helper()
	var mu sync.Mutex
	files := map[string][]byte{}
	sizes := map[string]int64{} // zeros, by size only
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/upload">upload</a></body></html>`)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fmt.Fprint(w, `<html><body><form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form></body></html>`)
			return
		}
		_ = r.ParseMultipartForm(256 << 20)
		f, h, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "no file", http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		if safe && len(b) > 2<<20 {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		if safe && strings.HasSuffix(h.Filename, ".png") {
			if c, _, err := image.DecodeConfig(bytes.NewReader(b)); err != nil || c.Width*c.Height > 1_000_000 {
				http.Error(w, "image too large", http.StatusUnprocessableEntity)
				return
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(h.Filename, ".zip") {
			zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				http.Error(w, "bad zip", http.StatusBadRequest)
				return
			}
			dir := "/files/" + strings.TrimSuffix(h.Filename, ".zip") + "/"
			if safe {
				var total uint64
				for _, e := range zr.File {
					total += e.UncompressedSize64
					target := path.Clean(dir + e.Name)
					if !strings.HasPrefix(target, dir) || e.Mode()&os.ModeSymlink != 0 || total > 1<<20 {
						http.Error(w, "archive refused", http.StatusUnprocessableEntity)
						return
					}
				}
			}
			for _, e := range zr.File {
				target := path.Clean(dir + e.Name)
				rc, err := e.Open()
				if err != nil {
					continue
				}
				switch {
				case e.Mode()&os.ModeSymlink != 0:
					files[target] = []byte("root:x:0:0:root:/root:/bin/sh\n")
				case e.UncompressedSize64 > 1<<20:
					n, _ := io.CopyN(io.Discard, rc, 1<<30) // the lax server expands what it gets, up to a gigabyte
					sizes[target] = n
				default:
					files[target], _ = io.ReadAll(rc)
				}
				_ = rc.Close()
			}
			fmt.Fprint(w, "extracted")
			return
		}
		files["/files/"+h.Filename] = b
		fmt.Fprintf(w, `<html><body><a href="/files/%s">uploaded</a></body></html>`, h.Filename)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b, ok := files[r.URL.Path]
		n, big := sizes[r.URL.Path]
		mu.Unlock()
		switch {
		case ok:
			_, _ = w.Write(b)
		case big:
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			if r.Method == http.MethodGet {
				_, _ = w.Write(make([]byte, n))
			}
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func TestUploadAbuse(t *testing.T) { //nolint:paralleltest // sets the test files' sizes
	oldBomb, oldSide, oldLarge := bombSize, floodSide, largeUpload
	bombSize, floodSide, largeUpload = 8<<20, 3000, 4<<20
	t.Cleanup(func() { bombSize, floodSide, largeUpload = oldBomb, oldSide, oldLarge })
	all := []string{ruleZipBomb, ruleZipSlip, ruleZipSymlink, rulePixelFlood, ruleUploadLarge}
	sort.Strings(all)
	for _, c := range []struct {
		name string
		safe bool
		want []string
	}{{"lax", false, all}, {"safe", true, nil}} {
		t.Run(c.name, func(t *testing.T) {
			url := abuseSite(t, c.safe)
			rep := enginetest.Run(t, url, engine.Dangerous, recon.Root{}, discovery.Crawl{MaxPages: 5}, UploadAbuse{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
			}
			sort.Strings(got)
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
	// Below dangerous, it doesn't run.
	run, _, err := engine.Selection{MaxIntrusiveness: engine.Intrusive}.Select([]engine.Check{UploadAbuse{}})
	if err != nil || len(run) != 0 {
		t.Errorf("selected at intrusive: %v %v", run, err)
	}
}
