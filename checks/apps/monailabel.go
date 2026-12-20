package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MONAILabel{}) }

const ruleMONAILabelUpload = "app.monai-label.cve-2026-133968"

// MONAILabel checks MONAI Label for CVE-2026-133968 (before 0.8.6): the
// datastore's image upload, PUT /datastore/image, open to anyone as it
// ships (authentication off), names the stored file after the image
// parameter as given, ../ included, so anyone writes files anywhere the
// server can (exploited for code execution).
//
// On MONAI Label (its /info/), it uploads a marker file as
// labels/../yawast-<random>: the climb resolves back into the datastore,
// so nothing lands outside it, but a vulnerable server keeps the path as
// given in the image's id, where 0.8.6 keeps only its name. The id echoed
// with its ../ is the finding; the image is deleted after. A file is
// written, so it runs at --level intrusive.
type MONAILabel struct{}

func (MONAILabel) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.monai-label",
		Name: "MONAI Label datastore path traversal (CVE-2026-133968)",
		Description: "On MONAI Label, uploads a marker image named labels/../yawast-<random> (back inside the datastore): the " +
			"name kept with its ../ means anyone writes files anywhere the server can. The image is deleted.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"apps", "monai", "ai", "upload", "rce"},
		Rules:         []string{ruleMONAILabelUpload},
	}
}

func (MONAILabel) Run(ctx context.Context, env *engine.Env) error {
	info, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/info/"}).String())
	if err != nil || info.Response.StatusCode != http.StatusOK || !bytes.Contains(info.Body, []byte(`"MONAILabel`)) {
		return nil
	}
	name := "labels/../yawast-" + strings.ToLower(inject.Letters(10))
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("params", "{}")
	fw, err := mw.CreateFormFile("file", "yawast.nii.gz")
	if err != nil {
		return nil
	}
	_, _ = fw.Write([]byte("yawast-" + inject.Token(16)))
	_ = mw.Close()
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/datastore/image", RawQuery: "image=" + url.QueryEscape(name)}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, &body)
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var r struct {
		Image string `json:"image"`
	}
	if json.Unmarshal(ex.Body, &r) != nil || r.Image == "" {
		return nil
	}
	defer func() {
		del := env.Target.ResolveReference(&url.URL{Path: "/datastore/image", RawQuery: "id=" + url.QueryEscape(r.Image)}).String()
		if dr, derr := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodDelete, del, nil); derr == nil {
			_, _ = env.HTTP.Do(dr)
		}
	}()
	if r.Image != name {
		return nil // stored under its name alone: fixed
	}
	ev := ex.Evidence()
	ev.Payload = "PUT /datastore/image?image=" + name
	ev.Highlight = `"image":"` + name + `"`
	ev.Data = map[string]string{"deleted": "true", "shown": "the datastore stored the upload under the name as given, ../ " +
		"included (this one climbed back into the datastore, and was deleted): a name climbing further writes anywhere the " +
		"server can"}
	env.Emit(finding.Finding{RuleID: ruleMONAILabelUpload, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPut, Parameter: "image", ParameterIn: "query"}, Evidence: ev})
	return nil
}
