package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var (
	testPipeSleep  = regexp.MustCompile(`\(%pipe%sleep (\d+)\) \(w\) file`)
	testPHPComment = regexp.MustCompile(`<\?php /\*[^*]*\*/ \?>`)
)

// TestUploadImageCommand: a site whose image processor runs an upload's
// PostScript in a Ghostscript that lets it out (CVE-2018-19475's
// document's sleep delays the answer) is reported under that CVE; one
// that doesn't isn't.
func TestUploadImageCommand(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				f, _, err := r.FormFile("file_upload")
				if err != nil {
					http.Error(w, "no file", http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(f)
				if m := testPipeSleep.FindSubmatch(b); m != nil && vulnerable && strings.Contains(string(b), "300367") {
					secs, _ := strconv.Atoi(string(m[1]))
					time.Sleep(time.Duration(secs) * time.Second)
				}
				fmt.Fprint(w, "Image size is: 1 x 1")
				return
			}
			fmt.Fprint(w, `<html><form method="post" enctype="multipart/form-data"><input type="file" name="file_upload"><input type="submit"></form></html>`)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second},
			recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Upload{})
		srv.Close()
		var keys []string
		for _, f := range enginetest.Find(rep, ruleUploadImageCommand) {
			keys = append(keys, f.Key)
		}
		want := "[]"
		if vulnerable {
			want = "[CVE-2018-19475]"
		}
		if fmt.Sprint(keys) != want {
			t.Errorf("vulnerable %v: %v, want %s", vulnerable, keys, want)
		}
	}
}

// TestUploadNamedByField: a form whose text field names the stored file
// (its default a file name) gets the upload's name there; with Apache's
// <FilesMatch "\.php$">, a name ending .php and a newline runs as PHP
// past a blocklist of PHP extensions (CVE-2017-15715).
func TestUploadNamedByField(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		files := map[string][]byte{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				f, _, err := r.FormFile("file")
				if err != nil {
					http.Error(w, "no file", http.StatusBadRequest)
					return
				}
				name := r.FormValue("name")
				if strings.HasSuffix(name, ".php") || strings.HasSuffix(name, ".phtml") || strings.HasSuffix(name, ".pht") {
					fmt.Fprint(w, "bad file")
					return
				}
				b, _ := io.ReadAll(f)
				mu.Lock()
				files["/"+name] = b
				mu.Unlock()
				fmt.Fprint(w, "ok")
				return
			}
			mu.Lock()
			b, ok := files[r.URL.Path]
			mu.Unlock()
			switch {
			case ok && vulnerable && strings.HasSuffix(r.URL.Path, ".php\n"):
				_, _ = w.Write(testPHPComment.ReplaceAll(b, nil)) // run: the comment is gone
			case ok:
				_, _ = w.Write(b)
			case r.URL.Path == "/":
				fmt.Fprint(w, `<html><form method="post" enctype="multipart/form-data"><input type="file" name="file">`+
					`<input type="text" name="name" value="evil.php"><input type="submit"></form></html>`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Upload{})
		srv.Close()
		var exts []string
		for _, f := range enginetest.Find(rep, ruleUploadExecuted) {
			exts = append(exts, f.Evidence.Data["extension"])
		}
		if want := vulnerable; (len(exts) == 1 && exts[0] == ".php\n") != want || (!want && len(exts) != 0) {
			t.Errorf("vulnerable %v: executed under %q", vulnerable, exts)
		}
		if len(enginetest.Find(rep, ruleUploadAnonymous)) != 1 {
			t.Errorf("vulnerable %v: the upload named by its field wasn't found", vulnerable)
		}
	}
}

// TestUploadImageFetch: with --oob, a site whose image processor fetches
// an MVG's fill URL (CVE-2016-3718: the host looked up) is reported; one
// that doesn't isn't.
func TestUploadImageFetch(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				f, _, err := r.FormFile("file_upload")
				if err != nil {
					http.Error(w, "no file", http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(f)
				if vulnerable && strings.Contains(string(b), "fill 'url(http://") {
					oobSrv.HitAll(string(b), "dns", "192.0.2.60")
				}
				fmt.Fprint(w, "Image size is: 1 x 1")
				return
			}
			fmt.Fprint(w, `<html><form method="post" enctype="multipart/form-data"><input type="file" name="file_upload"><input type="submit"></form></html>`)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive,
			engine.Settings{TimeDelay: time.Second, OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond},
			recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Upload{})
		srv.Close()
		oobSrv.Close()
		if got := len(enginetest.Find(rep, ruleUploadImageFetch)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
