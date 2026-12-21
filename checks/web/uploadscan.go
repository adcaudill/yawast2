package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(UploadScan{}) }

const ruleUploadNoScan = "http.upload.no-malware-scan"

// eicarObfuscated is the EICAR anti-malware test file, each byte XORed with
// 0x5A: yawast's source and binary never hold the file itself, which
// anti-malware tools would flag.
const eicarObfuscated = "Am8Vewp/GhsKAW4GCgACb25yCgRzbRkZc20nfh8TGRsIdwkOGxQeGwgedxsUDhMMEwgPCXcOHwkOdxwTFh97fhJxEnA="

// eicar decodes the EICAR test file, when it's about to be sent.
func eicar() []byte {
	b, _ := base64.StdEncoding.DecodeString(eicarObfuscated)
	for i := range b {
		b[i] ^= 0x5A
	}
	return b
}

// UploadScan uploads the EICAR test file, the harmless file every
// anti-malware product detects by agreement, through each upload form, and
// reports a form where it is stored and served back unchanged: uploads
// aren't scanned for malware. It's opt-in: sending and fetching the file
// can set off anti-malware on the scanning machine, in CI, or on the
// network in between. The file is left out of the report (its evidence
// names it, without its bytes), and stays on the server, at the URL given.
type UploadScan struct{}

func (UploadScan) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.upload-scan",
		Name: "Uploads scanned for malware",
		Description: "Uploads the EICAR anti-malware test file through each upload form, and reports one that " +
			"serves it back unchanged (opt-in: anti-malware on the scanning machine or network may flag it).",
		Phase:         engine.PhaseWrite, // stores content; after the active checks compare pages
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		After:         []string{"http.upload"},
		Tags:          []string{"upload", "forms"},
		Rules:         []string{ruleUploadNoScan},
	}
}

func (UploadScan) Run(ctx context.Context, env *engine.Env) error {
	for _, f := range uploadForms(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := &uploader{env: env, form: f, profile: stack.Of(env)}
		if fd := u.malwareScan(ctx); fd != nil {
			env.Emit(*fd)
		}
	}
	return nil
}

// malwareScan uploads the EICAR file, as a text file, then with the
// image extensions upload forms take, and looks for it where the site
// serves uploads.
func (u *uploader) malwareScan(ctx context.Context) *finding.Finding {
	stem := "yawast-eicar-" + strings.ToLower(inject.Letters(8))
	file := eicar()
	// What to look for in what comes back: the file's unique middle.
	marker := string(file[28:63])
	for _, t := range []struct{ ext, ctype string }{{".txt", "text/plain"}, {".gif", "image/gif"}, {".jpg", "image/jpeg"}} {
		up := upload{name: stem + t.ext, ctype: t.ctype, content: file}
		ex, where, served := u.try(ctx, up, marker)
		if served == nil {
			continue
		}
		u.env.Note("uploaded the EICAR test file through " + u.form.action.Path + "; remove it: " + where)
		ev := finding.Evidence{Payload: up.name + " (" + up.ctype + "): the EICAR test file (left out of the report)",
			Data: map[string]string{"stored_at": where, "form": u.form.page.String(), "field": u.form.field,
				"upload_status": http.StatusText(ex.Response.StatusCode),
				"how":           "the EICAR test file, which anti-malware detects by agreement, was stored and served back unchanged"}}
		return &finding.Finding{RuleID: ruleUploadNoScan, Confidence: finding.ConfidenceFirm, Location: u.location(), Evidence: ev}
	}
	return nil
}
