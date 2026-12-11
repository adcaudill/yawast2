package inject

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

func TestMultipartForm(t *testing.T) {
	action, _ := url.Parse("https://example.com/profile")
	f := htmlx.Form{Action: action, Method: "POST", Enctype: "multipart/form-data", Fields: []htmlx.Field{
		{Name: "display_name", Type: "text", Value: "Ann"}, {Name: "bio", Type: "textarea"}, {Name: "avatar", Type: "file"},
	}}
	pts := FromForm(f, "test")
	if len(pts) != 2 || pts[0].Location != LocMultipart || strings.Join(pts[0].Files, ",") != "avatar" {
		t.Fatalf("points: %+v", pts)
	}
	req, err := pts[0].Build(context.Background(), "'", Append)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(raw))
	if err := req.ParseMultipartForm(1 << 20); err != nil {
		t.Fatal(err)
	}
	// The file input sent as a browser sends one with no file chosen: a
	// part with an empty filename, which a server stores nothing from.
	if req.FormValue("display_name") != "Ann'" || len(req.MultipartForm.File["avatar"]) != 0 ||
		!strings.Contains(string(raw), `name="avatar"; filename=""`) {
		t.Errorf("form: %v\n%s", req.MultipartForm, raw)
	}

	// A captured multipart request: its fields are points too.
	body, ct, _ := multipartBody(url.Values{"q": {"x"}}, []string{"doc"})
	got := FromRequest("POST", action, ct, body, nil, "test")
	if len(got) != 1 || got[0].Name != "q" || got[0].Location != LocMultipart || !got[0].Multipart {
		t.Errorf("captured: %+v", got)
	}
}

func TestXMLPoints(t *testing.T) {
	doc := `<?xml version="1.0"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>
  <m:Order xmlns:m="urn:shop"><m:sku>WID-1</m:sku><m:qty>2</m:qty><m:note></m:note><m:gift/><m:qty>3</m:qty></m:Order>
</soap:Body></soap:Envelope>`
	u, _ := url.Parse("https://example.com/soap")
	pts := FromRequest("POST", u, "text/xml; charset=utf-8", doc, nil, "test")
	var names []string
	for _, p := range pts {
		names = append(names, p.Name+"="+p.Value)
	}
	if strings.Join(names, " ") != "Envelope/Body/Order/sku=WID-1 Envelope/Body/Order/qty=2 Envelope/Body/Order/note= Envelope/Body/Order/qty[1]=3" {
		t.Fatalf("points: %v", names)
	}
	req, err := pts[0].Build(context.Background(), "<'&>", Append)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	want := strings.Replace(doc, "WID-1", "WID-1&lt;&#39;&amp;&gt;", 1)
	if string(b) != want || req.Header.Get("Content-Type") != "text/xml; charset=utf-8" {
		t.Errorf("body:\n%s", b)
	}
	// A point elsewhere in the request resends the XML unchanged.
	q := Point{Method: http.MethodPost, URL: u, Location: LocQuery, Name: "v", XML: []byte(doc)}
	req, _ = q.Build(context.Background(), "1", Replace)
	b, _ = io.ReadAll(req.Body)
	if string(b) != doc {
		t.Errorf("unchanged body: %s", b)
	}
}

// TestAntiForgeryNotAPoint: a form's hidden anti-forgery token, and its
// method override (_method), are sent as
// given, not injected into.
func TestAntiForgeryNotAPoint(t *testing.T) {
	action, _ := url.Parse("https://example.com/repo/issues/new")
	f := htmlx.Form{Action: action, Method: "POST", Fields: []htmlx.Field{
		{Name: "_csrf", Type: "hidden", Value: "tok"}, {Name: "title", Type: "text"}, {Name: "repo_id", Type: "hidden", Value: "2"},
		{Name: "_method", Type: "hidden", Value: "PATCH"},
		{Name: "__RequestVerificationToken", Type: "hidden", Value: "t2"}, {Name: "csrf_note", Type: "text"},
	}}
	var names []string
	for _, p := range FromForm(f, "test") {
		names = append(names, p.Name)
		if p.Body.Get("_csrf") != "tok" || p.Body.Get("_method") != "PATCH" {
			t.Errorf("%s: token not sent: %v", p.Name, p.Body)
		}
	}
	if strings.Join(names, ",") != "title,repo_id,csrf_note" {
		t.Errorf("points: %v", names)
	}
}
