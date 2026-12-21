package web

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(UploadAbuse{}) }

const (
	ruleZipSlip     = "http.upload.zip-slip"
	ruleZipSymlink  = "http.upload.archive-symlink"
	ruleZipBomb     = "http.upload.decompression-bomb"
	rulePixelFlood  = "http.upload.pixel-flood"
	ruleUploadLarge = "http.upload.size-unlimited"
)

// Sizes for http.upload-abuse (variables, for tests).
var (
	bombSize      int64 = 256 << 20 // a decompression bomb's file, expanded
	floodSide           = 30000     // a pixel flood's width and height
	largeUpload         = 64 << 20  // a large upload's size
	slipDepth           = 3         // ../ levels tried
	passwdPattern       = regexp.MustCompile(`root:[^:\n]*:0:0:`)
)

// UploadAbuse tests how the site handles hostile files, through its upload
// forms (ASVS V5.2, V5.3.3), at --level dangerous only, for test systems:
// each test writes to the server, and some are meant to exhaust it.
//
//   - zip slip: a ZIP whose entries are named ../name, ../../name, and so
//     on, each holding a random marker; one served above where the archive
//     was extracted shows the server writes outside it;
//   - symlinks: a ZIP holding a symbolic link to /etc/passwd; the extracted
//     file serving it shows the link was kept, and followed;
//   - a decompression bomb: a ZIP of about 256 KB holding 256 MiB of zeros;
//     the extracted file served at its full size shows no size limit was
//     checked before extracting;
//   - a pixel flood: a PNG of 30,000 x 30,000 pixels in about a megabyte,
//     stored and served back (no pixel limit);
//   - a large file: 64 MiB, stored and served back (no size limit).
//
// Archive tests need the site to extract what it's given; the others, to
// store it. Every file holds only zeros and markers. The files stay on the
// server, at the URLs given in the check's notes.
type UploadAbuse struct{}

func (UploadAbuse) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.upload-abuse",
		Name: "Hostile uploads (zip slip, symlinks, bombs, floods, size)",
		Description: "At --level dangerous, for test systems: uploads a ZIP with ../ entries (zip slip), one with a " +
			"symlink to /etc/passwd, a decompression bomb, a 30,000x30,000-pixel PNG, and a 64 MiB file through each " +
			"upload form, and reports what the site extracts, follows, or stores.",
		Phase:         engine.PhaseWrite, // stores content; after the active checks compare pages
		Intrusiveness: engine.Dangerous,
		After:         []string{"http.upload", "http.upload-scan"},
		Tags:          []string{"upload", "forms"},
		Rules:         []string{ruleZipSlip, ruleZipSymlink, ruleZipBomb, rulePixelFlood, ruleUploadLarge},
	}
}

func (UploadAbuse) Run(ctx context.Context, env *engine.Env) error {
	for _, f := range uploadForms(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := &uploader{env: env, form: f, profile: stack.Of(env)}
		u.abuse(ctx)
	}
	return nil
}

// zipEntry is one file in an archive built for a test.
type zipEntry struct {
	name    string
	data    []byte
	symlink bool  // data is the link's target
	zeros   int64 // instead of data: this many zero bytes
}

// buildZip writes entries as a ZIP.
func buildZip(entries []zipEntry) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.symlink {
			h.Method = zip.Store
			h.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			continue
		}
		if e.zeros > 0 {
			chunk := make([]byte, 1<<20)
			for left := e.zeros; left > 0; left -= int64(len(chunk)) {
				_, _ = w.Write(chunk[:min(int64(len(chunk)), left)])
			}
			continue
		}
		_, _ = w.Write(e.data)
	}
	_ = zw.Close()
	return b.Bytes()
}

// floodPNG is a grayscale PNG of side x side pixels, all black, holding
// marker in a text chunk: small to send, huge to decode.
func floodPNG(side int, marker string) []byte {
	var out bytes.Buffer
	out.Write([]byte("\x89PNG\r\n\x1a\n"))
	chunk := func(typ string, data []byte) {
		_ = binary.Write(&out, binary.BigEndian, uint32(len(data))) //nolint:gosec // a chunk's length
		out.WriteString(typ)
		out.Write(data)
		c := crc32.NewIEEE()
		_, _ = c.Write([]byte(typ))
		_, _ = c.Write(data)
		_ = binary.Write(&out, binary.BigEndian, c.Sum32())
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], uint32(side)) //nolint:gosec // a test image's size
	binary.BigEndian.PutUint32(ihdr[4:], uint32(side)) //nolint:gosec // a test image's size
	ihdr[8], ihdr[9] = 8, 0                            // 8-bit grayscale
	chunk("IHDR", ihdr)
	chunk("tEXt", append([]byte("Comment\x00"), marker...))
	var idat bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&idat, zlib.BestCompression)
	row := make([]byte, side+1) // the filter byte, then the pixels
	for range side {
		_, _ = zw.Write(row)
	}
	_ = zw.Close()
	chunk("IDAT", idat.Bytes())
	chunk("IEND", nil)
	return out.Bytes()
}

// fetch GETs (or, with head, HEADs) a path on the form's host.
func (u *uploader) fetch(ctx context.Context, p string, head bool) *httpx.Exchange {
	ref, err := u.form.action.Parse(p)
	if err != nil {
		return nil
	}
	method := http.MethodGet
	if head {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, ref.String(), nil)
	if err != nil {
		return nil
	}
	ex, err := u.env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	return ex
}

// ancestor is dir's parent n levels up ("/" at most).
func ancestor(dir string, n int) string {
	d := path.Clean(dir)
	for range n {
		d = path.Dir(d)
	}
	if !strings.HasSuffix(d, "/") {
		d += "/"
	}
	return d
}

// emitAbuse reports one of the tests.
func (u *uploader) emitAbuse(rule string, conf finding.Confidence, ex *httpx.Exchange, payload string, data map[string]string) {
	data["form"] = u.form.page.String()
	ev := finding.Evidence{Payload: payload, Data: data}
	if ex != nil {
		ev.Request = ex.Evidence().Request
	}
	u.env.Emit(finding.Finding{RuleID: rule, Confidence: conf, Location: u.location(), Evidence: ev})
}

func (u *uploader) abuse(ctx context.Context) {
	stem := "yawast-" + strings.ToLower(inject.Letters(10))
	if _, _, served, _ := u.baseline(ctx, stem, "yw"+strings.ToLower(inject.Letters(12))); served == nil {
		return // where uploads go is unknown
	}
	defer func() {
		u.env.Note("uploaded hostile test files through " + u.form.action.Path + " (markers and zeros); remove them, " +
			"and what the site extracted from them: " + strings.Join(u.stored, ", "))
	}()
	u.archives(ctx, stem)
	if ctx.Err() != nil {
		return
	}
	// A pixel flood: stored and served back as sent.
	marker := "yw" + strings.ToLower(inject.Letters(12))
	flood := upload{name: stem + "-flood.png", ctype: "image/png", content: floodPNG(floodSide, marker)}
	if ex, where, served := u.try(ctx, flood, marker); served != nil {
		u.stored = append(u.stored, where)
		u.emitAbuse(rulePixelFlood, finding.ConfidenceFirm, ex, flood.name+": a PNG of "+strconv.Itoa(floodSide)+"x"+
			strconv.Itoa(floodSide)+" pixels ("+strconv.Itoa(len(flood.content))+" bytes)",
			map[string]string{"stored_at": where, "pixels": strconv.Itoa(floodSide * floodSide)})
	}
	if ctx.Err() != nil {
		return
	}
	// A large file, as the image type the form took.
	marker = "yw" + strings.ToLower(inject.Letters(12))
	big := append(imageWith(u.ctype, marker), make([]byte, largeUpload)...)
	ext := map[string]string{"image/gif": ".gif", "image/png": ".png", "image/jpeg": ".jpg"}[u.ctype]
	up := upload{name: stem + "-large" + ext, ctype: u.ctype, content: big}
	if ex, where, served := u.try(ctx, up, marker); served != nil {
		u.stored = append(u.stored, where)
		u.emitAbuse(ruleUploadLarge, finding.ConfidenceFirm, ex, up.name+": "+strconv.Itoa(len(big))+" bytes",
			map[string]string{"stored_at": where, "bytes": strconv.Itoa(len(big))})
	}
}

// archives uploads the ZIP tests. The first finds where the site extracts
// archives (an entry with a marker); the slip, symlink, and bomb entries
// are looked for from there.
func (u *uploader) archives(ctx context.Context, stem string) {
	arch := stem + "-archive"
	inside := arch + "-inside.txt"
	marker := "yw" + strings.ToLower(inject.Letters(12))
	entries := []zipEntry{{name: inside, data: []byte(marker)}}
	slips := map[int]string{}
	for k := 1; k <= slipDepth; k++ {
		slips[k] = "yw" + strings.ToLower(inject.Letters(12))
		entries = append(entries, zipEntry{name: strings.Repeat("../", k) + arch + "-slip-" + strconv.Itoa(k) + ".txt", data: []byte(slips[k])})
	}
	ex, _, _ := u.send(ctx, upload{name: arch + ".zip", ctype: "application/zip", content: buildZip(entries)})
	if ex == nil || ex.Response.StatusCode >= 400 {
		return // archives refused
	}
	// Where it extracted to: the upload directory, or a directory named
	// after the archive in it.
	var dir string
	for _, d := range []string{u.dir, u.dir + arch + "/", u.dir + arch + ".zip/", u.dir + "extracted/"} {
		if got := u.fetch(ctx, d+inside, false); got != nil && bytes.Contains(got.Body, []byte(marker)) {
			dir = d
			u.stored = append(u.stored, got.Request.URL.String())
			break
		}
	}
	if dir == "" {
		return // not extracted, or nowhere yawast can see
	}
	for k := 1; k <= slipDepth && ctx.Err() == nil; k++ {
		name := arch + "-slip-" + strconv.Itoa(k) + ".txt"
		at := ancestor(dir, k)
		if got := u.fetch(ctx, at+name, false); got != nil && bytes.Contains(got.Body, []byte(slips[k])) {
			u.stored = append(u.stored, got.Request.URL.String())
			u.emitAbuse(ruleZipSlip, finding.ConfidenceCertain, ex, "a ZIP entry named "+strings.Repeat("../", k)+name,
				map[string]string{"extracted_to": dir, "written_to": got.Request.URL.String(), "levels": strconv.Itoa(k)})
			break
		}
	}
	// A symbolic link to /etc/passwd.
	link := stem + "-link.txt"
	m2 := "yw" + strings.ToLower(inject.Letters(12))
	ex2, _, _ := u.send(ctx, upload{name: stem + "-links.zip", ctype: "application/zip",
		content: buildZip([]zipEntry{{name: link, data: []byte("/etc/passwd"), symlink: true}, {name: stem + "-links.txt", data: []byte(m2)}})})
	if ex2 != nil && ex2.Response.StatusCode < 400 {
		ldir := strings.Replace(dir, arch, stem+"-links", 1)
		if got := u.fetch(ctx, ldir+link, false); got != nil && passwdPattern.Match(got.Body) {
			u.stored = append(u.stored, got.Request.URL.String())
			u.emitAbuse(ruleZipSymlink, finding.ConfidenceCertain, ex2, "a ZIP holding "+link+", a symbolic link to /etc/passwd",
				map[string]string{"served_at": got.Request.URL.String(), "shown": passwdPattern.FindString(string(got.Body))})
		}
	}
	// A decompression bomb.
	bomb := stem + "-bomb.bin"
	ex3, _, _ := u.send(ctx, upload{name: stem + "-bomb.zip", ctype: "application/zip",
		content: buildZip([]zipEntry{{name: bomb, zeros: bombSize}})})
	if ex3 != nil && ex3.Response.StatusCode < 400 {
		bdir := strings.Replace(dir, arch, stem+"-bomb", 1)
		if got := u.fetch(ctx, bdir+bomb, true); got != nil && got.Response.ContentLength == bombSize {
			u.stored = append(u.stored, got.Request.URL.String())
			u.emitAbuse(ruleZipBomb, finding.ConfidenceCertain, ex3, "a ZIP holding "+strconv.FormatInt(bombSize, 10)+" bytes of zeros",
				map[string]string{"extracted_to": got.Request.URL.String(), "expanded_bytes": strconv.FormatInt(bombSize, 10)})
		}
	}
}
