package browser

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// TestPrintPDF prints a document that tries to load an image, a style
// sheet, a frame, and to fetch with a script, and checks the PDF comes back
// and nothing reached the network.
func TestPrintPDF(t *testing.T) {
	if Find("") == "" {
		t.Skip("no Chrome or Chromium")
	}
	// Chrome refuses a page's requests to loopback on its own; with that
	// off, only PrintPDF's blocking stands between the document and the
	// test server.
	pdfTestFlags = []chromedp.ExecAllocatorOption{chromedp.Flag("disable-features", "LocalNetworkAccessChecks,PrivateNetworkAccessRespectPreflightResults,BlockInsecurePrivateNetworkRequests")}
	defer func() { pdfTestFlags = nil }()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	doc := `<!DOCTYPE html><html><head><title>t</title><link rel="stylesheet" href="` + srv.URL + `/s.css"></head><body>` +
		`<h1>Report</h1><img src="` + srv.URL + `/i.png"><iframe src="` + srv.URL + `/f"></iframe>` +
		`<script>fetch("` + srv.URL + `/x"); document.body.append("SCRIPT RAN")</script></body></html>`
	pdf, err := PrintPDF(context.Background(), []byte(doc), PDFOptions{Footer: "footer <b>"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("not a PDF: %q", pdf[:min(len(pdf), 16)])
	}
	time.Sleep(500 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("the document reached the network %d times", n)
	}
}

func TestPrintPDFNoBrowser(t *testing.T) {
	if _, err := PrintPDF(context.Background(), []byte("<p>x"), PDFOptions{Exec: "/nonexistent/chrome"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}
