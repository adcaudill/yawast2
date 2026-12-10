package inject

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"sort"
	"strings"
)

// multipartBody encodes fields (sorted, for deterministic requests) as
// multipart/form-data, with an empty file part for each file input, as a
// browser sends one with no file chosen: the fields reach the handler,
// and a server that stores what's uploaded (WordPress's media-new.php, one
// file per request) has nothing to store. http.upload tests uploads.
func multipartBody(fields url.Values, files []string) (string, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range fields[k] {
			if err := w.WriteField(k, v); err != nil {
				return "", "", err
			}
		}
	}
	for _, f := range files {
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", `form-data; name="`+partNameEscaper.Replace(f)+`"; filename=""`)
		h.Set("Content-Type", "application/octet-stream")
		if _, err := w.CreatePart(h); err != nil {
			return "", "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", "", err
	}
	return buf.String(), w.FormDataContentType(), nil
}

var partNameEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// parseMultipart reads a multipart/form-data body into its fields and the
// names of its file parts.
func parseMultipart(contentType, body string) (url.Values, []string, bool) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return nil, nil, false
	}
	r := multipart.NewReader(bytes.NewReader([]byte(body)), params["boundary"])
	fields := url.Values{}
	var files []string
	for {
		part, err := r.NextPart()
		if errors.Is(err, io.EOF) {
			return fields, files, true
		}
		if err != nil {
			return nil, nil, false
		}
		// A file part, chosen or not: its disposition names a filename,
		// empty when no file was chosen.
		if _, dp, err := mime.ParseMediaType(part.Header.Get("Content-Disposition")); err == nil {
			if _, ok := dp["filename"]; ok {
				files = append(files, part.FormName())
				continue
			}
		}
		b, err := io.ReadAll(io.LimitReader(part, 1<<16))
		if err != nil {
			return nil, nil, false
		}
		fields.Add(part.FormName(), string(b))
	}
}
