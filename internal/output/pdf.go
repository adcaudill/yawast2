package output

import (
	"bytes"
	"context"
	"io"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// PDFBrowser is the Chrome or Chromium executable the PDF report is printed
// with; "" to find one (--browser sets it).
var PDFBrowser string

// pdfWriter prints the HTML report to PDF with headless Chrome: the same
// report, in its print layout, with page numbers.
type pdfWriter struct{ w io.Writer }

func (*pdfWriter) OnEvent(finding.Event) {}

func (p *pdfWriter) Finish(r *finding.Report) error {
	var doc bytes.Buffer
	if err := (&htmlWriter{w: &doc}).Finish(r); err != nil {
		return err
	}
	pdf, err := browser.PrintPDF(context.Background(), doc.Bytes(), browser.PDFOptions{
		Exec:   PDFBrowser,
		Footer: "yawast report: " + r.Target,
	})
	if err != nil {
		return err
	}
	_, err = p.w.Write(pdf)
	return err
}

// PDFAvailable reports whether a PDF report can be printed: it needs Chrome
// or Chromium.
func PDFAvailable() bool { return browser.Find(PDFBrowser) != "" }
