package xxe_test

import (
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/xxe"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

var entityDecl = regexp.MustCompile(`<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>`)

const passwd = "root:x:0:0:root:/root:/bin/bash\n" //nolint:gosec // a passwd line has no credentials

// expand simulates a parser with external entities enabled: entities that
// name /etc/passwd expand to it.
func expand(body string) string {
	for _, m := range entityDecl.FindAllStringSubmatch(body, -1) {
		v := ""
		if m[2] == "file:///etc/passwd" {
			v = passwd
		}
		body = strings.ReplaceAll(body, "&"+m[1]+";", v)
	}
	return regexp.MustCompile(`(?s)<!DOCTYPE.*?\]>`).ReplaceAllString(body, "")
}

func readSKU(w http.ResponseWriter, body string) {
	var v struct {
		SKU string `xml:"sku"`
	}
	if err := xml.Unmarshal([]byte(body), &v); err != nil {
		http.Error(w, "bad XML", http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, "imported %s", html.EscapeString(v.SKU))
}

func TestXXE(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/xml", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		readSKU(w, expand(string(b)))
	})
	// Takes JSON, but also XML.
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(r.Header.Get("Content-Type"), "xml") {
			readSKU(w, expand(string(b)))
			return
		}
		fmt.Fprint(w, "ok")
	})
	// Rejects DOCTYPEs.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "<!DOCTYPE") {
			http.Error(w, "DOCTYPE not allowed", http.StatusBadRequest)
			return
		}
		readSKU(w, string(b))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	doc := `<?xml version="1.0"?><stock><sku>WID-1</sku></stock>`
	var pts []inject.Point
	for _, path := range []string{"/xml", "/safe"} {
		u, _ := url.Parse(srv.URL + path)
		pts = append(pts, inject.FromRequest("POST", u, "application/xml", doc, nil, "test")...)
	}
	u, _ := url.Parse(srv.URL + "/json")
	pts = append(pts, inject.FromRequest("POST", u, "application/json", `{"sku":"WID-1"}`, nil, "test")...)

	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: pts}, xxe.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["technique"]
	}
	if got["/xml"] != "xml-body" || got["/json"] != "content-type-switch" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
