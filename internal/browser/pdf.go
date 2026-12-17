package browser

import (
	"context"
	"fmt"
	"html"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// pdfTestFlags are Chrome flags tests add (to turn off Chrome's own
// local-network checks, which would hide whether PrintPDF's blocking works).
var pdfTestFlags []chromedp.ExecAllocatorOption

// PDFOptions shape a printed page.
type PDFOptions struct {
	// Exec is the Chrome or Chromium executable; "" to find one.
	Exec string
	// Footer is text printed at the foot of every page, beside the page
	// number.
	Footer string
}

// PrintPDF prints an HTML document to PDF in a headless Chrome of its own,
// with scripts off and every network request refused: the document is shown
// as it is (a report holds responses from the target, escaped, which must
// never run or load anything).
func PrintPDF(ctx context.Context, doc []byte, o PDFOptions) ([]byte, error) {
	exe := Find(o.Exec)
	if exe == "" {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(exe), chromedp.NoSandbox, chromedp.DisableGPU)
	opts = append(opts, pdfTestFlags...)
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	defer allocCancel()
	bctx, bcancel := chromedp.NewContext(allocCtx)
	defer bcancel()

	// Refuse every request the page would make (images, fonts, frames):
	// about:blank is the only page, and the document is set into it.
	if err := chromedp.Listen(bctx, func(ev any) {
		if e, ok := ev.(*fetch.EventRequestPaused); ok {
			id := e.RequestID
			go func() {
				_, _ = chromedp.Call(bctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: id, ErrorReason: network.ErrorReasonBlockedByClient})
			}()
		}
	}); err != nil {
		return nil, err
	}
	footer := `<div style="font-family: Helvetica, Arial, sans-serif; font-size: 8px; color: #59636e; width: 100%; padding: 0 12mm; display: flex; justify-content: space-between;">` +
		`<span>` + html.EscapeString(o.Footer) + `</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`
	yes := true
	margin, bottom := 0.6, 0.7
	out, err := func() ([]byte, error) {
		if _, err := chromedp.Call(bctx, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true}); err != nil {
			return nil, err
		}
		if err := chromedp.Do(bctx, chromedp.Navigate("about:blank")); err != nil {
			return nil, err
		}
		if _, err := chromedp.Call(bctx, fetch.Enable, fetch.EnableParams{}); err != nil {
			return nil, err
		}
		tree, err := chromedp.Call(bctx, page.GetFrameTree, cdp.Empty{})
		if err != nil {
			return nil, err
		}
		if _, err := chromedp.Call(bctx, page.SetDocumentContent, page.SetDocumentContentParams{FrameID: tree.FrameTree.Frame.ID, HTML: string(doc)}); err != nil {
			return nil, err
		}
		res, err := chromedp.Call(bctx, page.PrintToPDF, page.PrintToPDFParams{
			PrintBackground: &yes, PreferCSSPageSize: &yes, DisplayHeaderFooter: &yes,
			MarginTop: &margin, MarginBottom: &bottom, MarginLeft: &margin, MarginRight: &margin,
			HeaderTemplate: "<span></span>", FooterTemplate: footer,
			GenerateTaggedPDF: &yes, GenerateDocumentOutline: &yes,
		})
		if err != nil {
			return nil, err
		}
		return res.Data, nil
	}()
	if err != nil {
		return nil, fmt.Errorf("printing the PDF: %w", err)
	}
	return out, nil
}
