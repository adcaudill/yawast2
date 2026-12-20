package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// strutsUploadSite is a Struts upload form; s2066 honors a capitalized
// file field with fileFileName, s2067 the top.fileFileName key.
func strutsUploadSite(s2066, s2067 bool) http.Handler {
	var mu sync.Mutex
	files := map[string]string{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "JSESSIONID=ABC123; Path=/; HttpOnly")
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/index.action"):
			_ = r.ParseMultipartForm(1 << 20) //nolint:gosec // a test server
			name, content := "", ""
			for _, field := range []string{"file", "File"} {
				if f, h, err := r.FormFile(field); err == nil {
					b, _ := io.ReadAll(f)
					content, name = string(b), path.Base(h.Filename)
					switch {
					case field == "File" && s2066 && r.FormValue("fileFileName") != "":
						name = r.FormValue("fileFileName")
					case field == "file" && s2067 && r.FormValue("top.fileFileName") != "":
						name = r.FormValue("top.fileFileName")
					}
				}
			}
			saved := path.Join("/upload", name)
			mu.Lock()
			files[saved] = content
			mu.Unlock()
			fmt.Fprint(w, "<html>uploaded</html>")
		default:
			mu.Lock()
			body, ok := files[r.URL.Path]
			mu.Unlock()
			if ok {
				fmt.Fprint(w, body)
				return
			}
			fmt.Fprint(w, `<html><form action="/index.action;jsessionid=ABC123" method="post" enctype="multipart/form-data">`+
				`<input type="file" name="file"><input type="submit"></form></html>`)
		}
	})
}

// TestStrutsUpload: each trick that saves the marker outside upload/ is
// reported under its CVE; a form that keeps the base name isn't.
func TestStrutsUpload(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		s2066, s2067 bool
		want         string
	}{
		{true, true, "[" + ruleStrutsS2066 + " " + ruleStrutsS2067 + "]"},
		{false, true, "[" + ruleStrutsS2067 + "]"},
		{false, false, "[]"},
	} {
		srv := httptest.NewServer(strutsUploadSite(tt.s2066, tt.s2067))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, StrutsUpload{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			if strings.HasPrefix(f.RuleID, "app.struts") {
				got = append(got, f.RuleID)
			}
		}
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%+v: %v, want %s", tt, got, tt.want)
		}
	}
}
