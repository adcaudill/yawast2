package xxe

import (
	"bytes"
	"context"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// An upload is a multipart request with a file: the form's other fields,
// and the file input's name. Servers parse uploaded XML (documents, feeds,
// SVG, a B2B order: Juice Shop's /file-upload) where they parse no XML
// bodies.
type upload struct {
	method string
	url    *url.URL
	fields url.Values
	file   string
	header http.Header
}

// uploads are the multipart requests the site's scripts sent with a file
// (held: discovery.render), and its multipart forms with a file input.
func uploads(env *engine.Env) []upload {
	var out []upload
	seen := map[string]bool{}
	add := func(u upload) {
		k := u.method + " " + u.url.Path + " " + u.file
		if !seen[k] && strings.EqualFold(u.url.Host, env.Target.Host) {
			seen[k] = true
			out = append(out, u)
		}
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		mt, params, err := mime.ParseMediaType(r.ContentType)
		if err != nil || mt != "multipart/form-data" {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil {
			continue
		}
		fields, file := url.Values{}, ""
		mr := multipart.NewReader(strings.NewReader(r.Body), params["boundary"])
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FileName() != "" {
				if file == "" {
					file = part.FormName()
				}
				continue
			}
			v, _ := io.ReadAll(io.LimitReader(part, 4096))
			fields.Add(part.FormName(), string(v))
		}
		if file == "" {
			continue
		}
		h := http.Header{}
		for k, v := range r.Headers {
			if !strings.EqualFold(k, "Content-Type") && !strings.EqualFold(k, "Content-Length") && !strings.EqualFold(k, "Cookie") {
				h.Set(k, v)
			}
		}
		add(upload{method: r.Method, url: u, fields: fields, file: file, header: h})
	}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Form.Action == nil || !strings.EqualFold(strings.TrimSpace(f.Form.Enctype), "multipart/form-data") {
			continue
		}
		for _, fld := range f.Form.Fields {
			if fld.Type == "file" && fld.Name != "" {
				add(upload{method: strings.ToUpper(f.Form.Method), url: f.Form.Action, fields: inject.Fill(f.Form.Fields), file: fld.Name})
				break
			}
		}
	}
	return out
}

// xmlFile is an XML document whose element's text is the entity, declared
// as uri.
func xmlFile(uri string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + doctype("yawast", uri) + "\n<yawast>&" + entity + ";</yawast>\n"
}

// sendUpload uploads body as an XML file (yawast.xml) with the upload's
// other fields.
func sendUpload(ctx context.Context, env *engine.Env, u upload, body string) (*httpx.Exchange, error) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, vs := range u.fields {
		for _, v := range vs {
			_ = w.WriteField(k, v)
		}
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="`+u.file+`"; filename="yawast.xml"`)
	h.Set("Content-Type", "text/xml")
	part, err := w.CreatePart(h)
	if err != nil {
		return nil, err
	}
	_, _ = part.Write([]byte(body))
	_ = w.Close()
	req, err := http.NewRequestWithContext(ctx, u.method, u.url.String(), &b)
	if err != nil {
		return nil, err
	}
	for k, vs := range u.header {
		req.Header[k] = append([]string(nil), vs...)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	return env.HTTP.Do(req)
}

// testUpload uploads an XML file whose entity reads a system file; then
// one for a file that can't exist, whose error names it.
func testUpload(ctx context.Context, env *engine.Env, u upload, targets []file) *finding.Finding {
	loc := finding.Location{URL: u.url.String(), Method: u.method, Parameter: u.file, ParameterIn: string(inject.LocMultipart)}
	for _, t := range targets {
		body := xmlFile(t.uri)
		ex, err := sendUpload(ctx, env, u, body)
		if err != nil {
			continue
		}
		if m := t.re.Find(ex.Body); m != nil {
			ev := ex.Evidence()
			ev.Payload = "yawast.xml: " + body
			ev.Highlight = string(m)
			ev.Data = map[string]string{"technique": "xml-upload", "file": t.name}
			return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}
		}
	}
	name := "yw" + strings.ToLower(inject.Letters(10))
	body := xmlFile("file:///" + name)
	ex, err := sendUpload(ctx, env, u, body)
	if err != nil {
		return nil
	}
	re := regexp.MustCompile(strings.ReplaceAll(missingFile, "{f}", regexp.QuoteMeta(name)))
	m := re.Find([]byte(html.UnescapeString(string(ex.Body))))
	if m == nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "yawast.xml: " + body
	ev.Highlight = string(m)
	ev.Data = map[string]string{"technique": "xml-upload error", "file": "/" + name,
		"how": "the parser tried to load a file named in an external entity, and reported it missing"}
	return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: ev}
}
