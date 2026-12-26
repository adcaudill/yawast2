package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/csp"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Upload{}) }

const (
	ruleUploadExecuted  = "http.upload.executed"
	ruleUploadActive    = "http.upload.active-content"
	ruleUploadAnonymous = "http.upload.anonymous"
	ruleUploadMetadata  = "http.upload.metadata-kept"
)

// maxUploadForms bounds the upload forms tested.
const maxUploadForms = 5

// Upload finds file uploads that store what anyone sends where the site
// serves it, and that keep a server page's extension, so the server runs
// it. Every file is inert: a marker, an image holding one, HTML with no
// script, and server pages whose only server-side content is a comment
// (`<?php /*a*/ ?>b`). A page that ran shows b without the comment; one
// that didn't shows the comment. The files stay on the server: their URLs
// are in the findings and the check's notes.
type Upload struct{}

func (Upload) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.upload",
		Name: "Unrestricted file upload",
		Description: "Uploads an image holding a random marker through each upload form, finds where the site " +
			"serves it, then HTML, SVG, and server pages (PHP, JSP, ASP.NET, SSI) under the extensions and " +
			"content types filters miss, whose only server-side content is a comment: one that is stripped " +
			"proves the server ran the file; and a PNG whose profile text names /etc/passwd, looked for in the " +
			"processed copy (ImageMagick's CVE-2022-44268); and images whose processing runs sleep (ImageTragick, " +
			"Ghostscript's sandbox escapes), timed.",
		Phase:         engine.PhaseWrite, // stores content; after the active checks compare pages
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"upload", "forms"},
		Rules: []string{ruleUploadExecuted, ruleUploadActive, ruleUploadAnonymous, ruleUploadMetadata, ruleUploadFileRead,
			ruleUploadImageCommand, ruleUploadImageFetch},
	}
}

// uploadForm is an upload form to test.
type uploadForm struct {
	page   *url.URL
	action *url.URL
	field  string // the file input's name
	accept string
}

func (Upload) Run(ctx context.Context, env *engine.Env) error {
	for _, f := range uploadForms(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := &uploader{env: env, form: f, profile: stack.Of(env)}
		u.run(ctx)
	}
	return nil
}

// uploadForms are the site's upload forms to test (multipart, with a file
// field, not held by the safety filter), up to maxUploadForms.
func uploadForms(env *engine.Env) []uploadForm {
	var forms []uploadForm
	seen := map[string]bool{}
	var held facts.Held
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		form := f.Form
		if form.Method != http.MethodPost || form.Action == nil || !strings.EqualFold(form.Action.Host, env.Target.Host) ||
			!strings.EqualFold(strings.TrimSpace(form.Enctype), "multipart/form-data") {
			continue
		}
		field, accept := "", ""
		for _, fld := range form.Fields {
			if fld.Type == "file" && fld.Name != "" {
				field, accept = fld.Name, fld.Accept
				break
			}
		}
		key := form.Action.Scheme + "://" + form.Action.Host + form.Action.Path + "#" + field
		if field == "" || seen[key] {
			continue
		}
		seen[key] = true
		if held.Hold(env, form.Method, form.Action.Path, inject.PageFormHazard(f.Page, form)) {
			continue
		}
		if len(forms) < maxUploadForms {
			forms = append(forms, uploadForm{page: f.Page, action: form.Action, field: field, accept: accept})
		}
	}
	held.Note(env, "were not submitted")
	return forms
}

type uploader struct {
	env     *engine.Env
	form    uploadForm
	profile *stack.Profile
	// Where the baseline landed: its directory, and whether the file kept
	// its name (otherwise each upload's response must say where it went).
	dir     string
	renamed bool
	ctype   string   // the image type the form took
	stored  []string // URLs of files left on the server
}

// upload is one file sent.
type upload struct {
	name, ctype string
	content     []byte
}

// imageWith is a 1x1 image of ctype holding marker: a GIF's comment, or
// after a PNG's or JPEG's end (parsers ignore what follows).
func imageWith(ctype, marker string) []byte {
	if ctype == "image/gif" {
		return gifWith(marker)
	}
	img := image.NewGray(image.Rect(0, 0, 1, 1))
	var b bytes.Buffer
	if ctype == "image/png" {
		_ = png.Encode(&b, img)
	} else {
		_ = jpeg.Encode(&b, img, nil)
	}
	return append(b.Bytes(), marker...)
}

// gifWith is a 1x1 GIF with marker (under 256 bytes) in a comment
// extension.
func gifWith(marker string) []byte {
	b := []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff")
	b = append(b, 0x21, 0xfe, byte(len(marker)&0xff))
	b = append(b, marker...)
	b = append(b, 0x00)
	b = append(b, []byte("\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b")...)
	return b
}

// baseline uploads an image holding marker, as the form takes one (a GIF,
// else a PNG or a JPEG: DVWA's medium level takes image/jpeg and image/png
// alone), and learns where the site serves uploads: u.ctype, u.dir, and
// u.renamed are set. It returns the upload and where it's served, or nil.
func (u *uploader) baseline(ctx context.Context, stem, marker string) (base upload, ex, served *httpx.Exchange, where string) {
	for _, img := range []struct{ ext, ctype string }{{".gif", "image/gif"}, {".png", "image/png"}, {".jpg", "image/jpeg"}} {
		base = upload{name: stem + img.ext, ctype: img.ctype, content: imageWith(img.ctype, marker)}
		if ex, where, served = u.try(ctx, base, marker); served != nil {
			break
		}
	}
	if served == nil {
		return base, nil, nil, ""
	}
	u.ctype = base.ctype
	u.stored = append(u.stored, where)
	dir, file := path.Split(mustPath(where))
	u.dir, u.renamed = dir, file != base.name
	return base, ex, served, where
}

func (u *uploader) run(ctx context.Context) {
	stem := "yawast-" + strings.ToLower(inject.Letters(10))
	marker := "yw" + strings.ToLower(inject.Letters(12))
	base, ex, served, where := u.baseline(ctx, stem, marker)
	// Last, whatever else happens: its timed uploads spend the endpoint's
	// creation budget, which the other probes need first.
	if served == nil {
		defer u.imageCommandLast(ctx, stem)
	}
	// An image the site processes into a copy of its own (resized, under a
	// new name) is never served back as sent: the profile probe looks at
	// the copy, whether or not the baseline was found.
	if f := u.imageFileRead(ctx, stem); f != nil {
		u.env.Emit(*f)
	}
	if served == nil {
		return
	}
	defer func() {
		u.env.Note("uploaded test files through " + u.form.action.Path + " (inert: markers, and comment-only pages); " +
			"remove them: " + strings.Join(u.stored, ", "))
	}()

	if _, signed := engine.Get(u.env.KB, facts.Session); !signed {
		ev := served.Evidence()
		ev.Payload = base.name + " (" + base.ctype + ")"
		ev.Highlight = marker
		ev.Data = map[string]string{"stored_at": where, "form": u.form.page.String(), "field": u.form.field}
		ev.Related = []finding.Exchange{ex.Exchange("The upload")}
		u.env.Emit(finding.Finding{RuleID: ruleUploadAnonymous, Confidence: finding.ConfidenceCertain,
			Location: u.location(), Evidence: ev})
	}

	if f := u.activeContent(ctx, stem); f != nil {
		u.env.Emit(*f)
	}
	if f := u.executable(ctx, stem); f != nil {
		u.env.Emit(*f)
	}
	if f := u.metadata(ctx, stem); f != nil {
		u.env.Emit(*f)
	}
	u.imageCommandLast(ctx, stem)
}

// jpegWithExif is a 1x1 JPEG whose EXIF ImageDescription is marker, as a
// camera writes a photo's details (and its location) into its EXIF.
func jpegWithExif(marker string) []byte {
	var img bytes.Buffer
	_ = jpeg.Encode(&img, image.NewGray(image.Rect(0, 0, 1, 1)), nil)
	desc := append([]byte(marker), 0)
	tiff := []byte{'I', 'I', 42, 0, 8, 0, 0, 0, 1, 0, // little-endian, IFD at 8, one entry
		0x0E, 0x01, 2, 0} // ImageDescription, ASCII
	tiff = binary.LittleEndian.AppendUint32(tiff, uint32(len(desc))) //nolint:gosec // a marker's length
	tiff = binary.LittleEndian.AppendUint32(tiff, 26)                // where the text starts
	tiff = binary.LittleEndian.AppendUint32(tiff, 0)                 // no next IFD
	tiff = append(tiff, desc...)
	app1 := append([]byte("Exif\x00\x00"), tiff...)
	seg := []byte{0xFF, 0xE1}
	seg = binary.BigEndian.AppendUint16(seg, uint16(len(app1)+2)) //nolint:gosec // a short segment
	seg = append(seg, app1...)
	b := img.Bytes()
	return append(append(append([]byte{}, b[:2]...), seg...), b[2:]...)
}

// metadata uploads a JPEG whose EXIF holds a marker: served back with it,
// the site keeps what uploaded files' metadata say (in real photos, where
// and when they were taken, and on what device).
func (u *uploader) metadata(ctx context.Context, stem string) *finding.Finding {
	marker := "yw" + strings.ToLower(inject.Letters(12))
	up := upload{name: stem + "-photo.jpg", ctype: "image/jpeg", content: jpegWithExif(marker)}
	ex, where, served := u.try(ctx, up, marker)
	if served == nil || !bytes.Contains(served.Body, []byte("Exif\x00\x00")) {
		return nil // not stored, or stored without its metadata
	}
	u.stored = append(u.stored, where)
	ev := served.Evidence()
	ev.Payload = up.name + ": a JPEG whose EXIF ImageDescription is " + marker
	ev.Highlight = marker
	ev.Data = map[string]string{"stored_at": where, "form": u.form.page.String(),
		"how": "the uploaded JPEG was served back with its EXIF metadata, the marker in it included"}
	ev.Related = []finding.Exchange{ex.Exchange("The upload")}
	return &finding.Finding{RuleID: ruleUploadMetadata, Confidence: finding.ConfidenceFirm, Location: u.location(), Evidence: ev}
}

func (u *uploader) location() finding.Location {
	return finding.Location{URL: u.form.action.String(), Method: http.MethodPost, Parameter: u.form.field, ParameterIn: string(inject.LocMultipart)}
}

func mustPath(raw string) string {
	if p, err := url.Parse(raw); err == nil {
		return p.Path
	}
	return raw
}

// activeContent uploads HTML and SVG holding only a marker: served inline
// as HTML or SVG from the site's origin, an attacker's file could carry
// script (stored cross-site scripting).
func (u *uploader) activeContent(ctx context.Context, stem string) *finding.Finding {
	for _, t := range []struct{ ext, ctype, body, want string }{
		{".html", "text/html", "<!DOCTYPE html><title>yawast</title><p>{m}</p>", "text/html"},
		{".svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><text>{m}</text></svg>`, "image/svg+xml"},
	} {
		marker := "yw" + strings.ToLower(inject.Letters(12))
		up := upload{name: stem + t.ext, ctype: t.ctype, content: []byte(strings.ReplaceAll(t.body, "{m}", marker))}
		ex, where, served := u.try(ctx, up, marker)
		if served == nil {
			continue
		}
		u.stored = append(u.stored, where)
		ct := strings.ToLower(served.Response.Header.Get("Content-Type"))
		if !strings.HasPrefix(ct, t.want) || strings.HasPrefix(strings.ToLower(served.Response.Header.Get("Content-Disposition")), "attachment") {
			continue
		}
		if noScript(served) {
			u.env.Note("uploaded " + t.ext + " files are served inline, with a Content-Security-Policy that runs no script: " + where)
			continue
		}
		ev := served.Evidence()
		ev.Payload = up.name + " (" + up.ctype + ")"
		ev.Highlight = marker
		ev.Data = map[string]string{"stored_at": where, "content_type": served.Response.Header.Get("Content-Type"), "form": u.form.page.String()}
		ev.Related = []finding.Exchange{ex.Exchange("The upload")}
		return &finding.Finding{RuleID: ruleUploadActive, Confidence: finding.ConfidenceCertain, Location: u.location(), Evidence: ev}
	}
	return nil
}

// serverPage is a server-side language's comment-only page: run, it shows
// the second marker alone; served as a file, the comment too.
type serverPage struct {
	label, dim, name string
	exts             []string
	page             func(m1, m2 string) string
	// ran reports whether the body shows the page ran (beyond the
	// comment being gone).
	ran func(body, m1, m2 string) bool
}

var commentStripped = func(body, m1, m2 string) bool {
	return strings.Contains(body, m2) && !strings.Contains(body, m1)
}

var serverPages = []serverPage{
	{label: "PHP", dim: stack.Language, name: "php",
		// .php.gif runs where Apache's AddHandler maps .php anywhere in
		// the name; the others are PHP extensions blocklists forget. .php
		// and a newline passes a blocklist of extensions, and Apache's
		// <FilesMatch "\.php$"> matches it ($ matches before a final
		// newline: httpd 2.4.0 to 2.4.29, CVE-2017-15715); it is sent only
		// where a form field names the file (a part's filename can't hold
		// a newline).
		exts: []string{".php", ".phtml", ".php5", ".php7", ".phar", ".pht", ".pHp", ".php.gif", ".php\n"},
		page: func(m1, m2 string) string { return "GIF89a<?php /*" + m1 + "*/ ?>" + m2 },
		ran:  commentStripped},
	{label: "JSP", dim: stack.Language, name: "java", exts: []string{".jsp"},
		page: func(m1, m2 string) string { return "<%-- " + m1 + " --%>" + m2 },
		ran:  commentStripped},
	{label: "ASP.NET", dim: stack.Language, name: "aspnet", exts: []string{".aspx"},
		page: func(m1, m2 string) string { return "<%-- " + m1 + " --%>" + m2 },
		ran:  commentStripped},
	// An unknown SSI directive: Apache and nginx answer it with their
	// error text, and drop it.
	{label: "SSI", exts: []string{".shtml"},
		page: func(m1, m2 string) string { return "<!--#yw" + m1 + " -->" + m2 },
		ran: func(body, m1, m2 string) bool {
			return commentStripped(body, m1, m2) && ssiError.MatchString(body)
		}},
}

var ssiError = regexp.MustCompile(`\[an error occurred while processing (?:this|the) directive\]`)

// executable uploads each language's comment-only page under its
// extensions, sent as a GIF (type and magic bytes, which filters check),
// for the languages the stack doesn't rule out.
func (u *uploader) executable(ctx context.Context, stem string) *finding.Finding {
	var rawServed []string
	for _, sp := range serverPages {
		if sp.dim != "" {
			if ex, _ := u.profile.Excludes(sp.dim, sp.name); ex {
				continue
			}
		}
		for i, ext := range sp.exts {
			m1, m2 := "yw"+strings.ToLower(inject.Letters(12)), "yw"+strings.ToLower(inject.Letters(12))
			up := upload{name: stem + "-" + strconv.Itoa(i) + ext, ctype: u.ctype, content: []byte(sp.page(m1, m2))}
			ex, where, served := u.try(ctx, up, m2)
			if served == nil {
				continue
			}
			u.stored = append(u.stored, where)
			body := string(served.Body)
			if !sp.ran(body, m1, m2) {
				if strings.Contains(body, m1) {
					rawServed = append(rawServed, where)
				}
				continue
			}
			ev := served.Evidence()
			ev.Payload = up.name + " (sent as " + up.ctype + "): " + string(up.content)
			ev.Highlight = m2
			ev.Data = map[string]string{"stored_at": where, "language": sp.label, "extension": ext, "form": u.form.page.String(),
				"how": "the uploaded page's only server-side content is a comment holding " + m1 + ", which the server " +
					"stripped when it ran the file: it shows " + m2 + " alone"}
			ev.Related = []finding.Exchange{ex.Exchange("The upload")}
			return &finding.Finding{RuleID: ruleUploadExecuted, Confidence: finding.ConfidenceCertain, Location: u.location(), Evidence: ev}
		}
	}
	if len(rawServed) > 0 {
		u.env.Note("server page extensions were stored and served as files, not run (a server configured to run " +
			"them later would): " + strings.Join(rawServed, ", "))
	}
	return nil
}

// try uploads up and finds where the site serves it: the response's links
// to it, then the directory earlier uploads landed in, then the usual
// upload directories. served is the file as fetched (its body holds
// marker), nil if it wasn't found.
func (u *uploader) try(ctx context.Context, up upload, marker string) (ex *httpx.Exchange, where string, served *httpx.Exchange) {
	ex, after, before := u.send(ctx, up)
	if ex == nil || ex.Response.StatusCode >= 400 {
		return nil, "", nil
	}
	var cands []*url.URL
	add := func(raw string) {
		if c, err := ex.Request.URL.Parse(raw); err == nil && strings.EqualFold(c.Host, u.form.action.Host) {
			for _, o := range cands {
				if o.String() == c.String() {
					return
				}
			}
			cands = append(cands, c)
		}
	}
	stem := strings.TrimSuffix(up.name, path.Ext(up.name))
	ext := path.Ext(up.name)
	for _, page := range []*httpx.Exchange{ex, after} {
		if page == nil {
			continue
		}
		for _, l := range pathTo(page, up.name) {
			add(l.String())
		}
		for _, l := range linksIn(page) {
			// Named after the upload, or new since the form's page and
			// with its extension (the site renamed it).
			p := l.Path
			if strings.Contains(p, stem) || (!before[l.String()] && strings.HasSuffix(strings.ToLower(p), strings.ToLower(ext))) {
				add(l.String())
			}
		}
	}
	if !u.renamed {
		if u.dir != "" {
			add(u.dir + url.PathEscape(up.name))
		}
		actionDir, _ := path.Split(u.form.action.Path)
		pageDir, _ := path.Split(u.form.page.Path)
		for _, d := range []string{actionDir, pageDir, "/uploads/", "/upload/", "/files/", "/media/", "/images/",
			"/static/uploads/", "/public/uploads/", "/assets/uploads/", "/attachments/", actionDir + "uploads/"} {
			add(d + url.PathEscape(up.name))
		}
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			return nil, "", nil
		}
		got, err := u.env.HTTP.Get(ctx, c.String())
		if err != nil || got.Response.StatusCode != http.StatusOK {
			continue
		}
		if bytes.Contains(got.Body, []byte(marker)) {
			return ex, c.String(), got
		}
	}
	return nil, "", nil
}

// linksIn returns the URLs a page links or points to, and quoted paths in
// its text (JSON answers: {"url": "/uploads/x.gif"}).
var quotedPath = regexp.MustCompile(`["'](/[^"'\s<>]{1,300})["']`)

// pathTo finds a path ending in name in a page's text: DVWA names where
// an upload went ("../../hackable/uploads/x.gif", then that it uploaded)
// in text, not a link.
func pathTo(ex *httpx.Exchange, name string) []*url.URL {
	var out []*url.URL
	re := regexp.MustCompile(`[A-Za-z0-9_.~/%-]*` + regexp.QuoteMeta(name))
	for _, m := range re.FindAll(ex.Body, 10) {
		if c, err := ex.Request.URL.Parse(string(m)); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func linksIn(ex *httpx.Exchange) []*url.URL {
	var out []*url.URL
	links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	for _, l := range links {
		out = append(out, l.URL)
	}
	for _, m := range quotedPath.FindAllSubmatch(ex.Body, -1) {
		if c, err := ex.Request.URL.Parse(string(m[1])); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// send fetches the form fresh (its tokens and cookies), fills it as a
// person would, and uploads up through the file field. after is the page
// a redirect leads to, if any; before, the links the form's page had.
func (u *uploader) send(ctx context.Context, up upload) (ex, after *httpx.Exchange, before map[string]bool) {
	page, err := u.env.HTTP.Get(ctx, u.form.page.String())
	if err != nil || page.Response.StatusCode >= 400 {
		return nil, nil, nil
	}
	before = map[string]bool{}
	for _, l := range linksIn(page) {
		before[l.String()] = true
	}
	var cookies []string
	for _, c := range page.Response.Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	var fields []htmlx.Field
	_, forms := htmlx.Parse(page.Request.URL, page.Body)
	for _, f := range forms {
		if f.Action != nil && f.Action.Path == u.form.action.Path {
			fields = f.Fields
			break
		}
	}
	values := inject.FillForm(htmlx.Form{Method: http.MethodPost, Action: u.form.action, Fields: fields})
	// A text field holding a file name (as a default: "evil.php",
	// "photo.jpg") names the stored file: it gets the upload's name too.
	named := false
	for _, f := range fields {
		if f.Type != "file" && fileNameValue.MatchString(f.Value) && values.Has(f.Name) {
			values.Set(f.Name, up.name)
			named = true
		}
	}
	filename := up.name
	if strings.ContainsAny(filename, "\r\n") {
		if !named {
			return nil, nil, nil // nowhere to send the name
		}
		filename = strings.NewReplacer("\r", "", "\n", "").Replace(filename)
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, vs := range values {
		for _, v := range vs {
			_ = mw.WriteField(k, v)
		}
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="`+escapeQuotes(u.form.field)+`"; filename="`+escapeQuotes(filename)+`"`)
	h.Set("Content-Type", up.ctype)
	if w, err := mw.CreatePart(h); err == nil {
		_, _ = w.Write(up.content)
	}
	_ = mw.Close()
	// Uploads under one name (a timed probe's repeats) overwrite one file:
	// they count once against the endpoint's creation budget.
	req, err := http.NewRequestWithContext(httpx.SameRecord(ctx, up.name), http.MethodPost, u.form.action.String(), bytes.NewReader(body.Bytes()))
	if err != nil {
		return nil, nil, nil
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", u.form.page.Scheme+"://"+u.form.page.Host)
	req.Header.Set("Referer", u.form.page.String())
	if len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	ex, err = u.env.HTTP.Do(req)
	if err != nil {
		return nil, nil, nil
	}
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if next, err := ex.Request.URL.Parse(loc); err == nil && strings.EqualFold(next.Host, u.form.action.Host) {
			after, _ = u.env.HTTP.Get(ctx, next.String())
		}
	}
	return ex, after, before
}

var quoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// fileNameValue is a form field's default that is a file name.
var fileNameValue = regexp.MustCompile(`^[\w.-]+\.[A-Za-z0-9]{1,5}$`)

func escapeQuotes(s string) string { return quoteEscaper.Replace(s) }

// noScript reports whether a response's Content-Security-Policy keeps any
// script from running in it: a sandbox without allow-scripts, or script
// sources of 'none' alone ('self' would run a script uploaded beside it).
func noScript(ex *httpx.Exchange) bool {
	for _, v := range ex.Response.Header.Values("Content-Security-Policy") {
		for _, p := range csp.ParseHeader(v, false) {
			if d := p.Get("sandbox"); d != nil && !slices.Contains(lowerAll(d.Sources), "allow-scripts") {
				return true
			}
			if src := p.ScriptSources(); len(src) == 1 && src[0] == "'none'" && !p.AllowsInline() {
				return true
			}
		}
	}
	return false
}

func lowerAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}
