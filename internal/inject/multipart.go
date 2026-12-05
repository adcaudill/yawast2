package inject

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"sort"
)

// fileContent is what a file input sends: a small text file.
const fileContent = "test\n"

// multipartBody encodes fields (sorted, for deterministic requests) and a
// test.txt file for each file input as multipart/form-data.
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
		part, err := w.CreateFormFile(f, "test.txt")
		if err != nil {
			return "", "", err
		}
		if _, err := io.WriteString(part, fileContent); err != nil {
			return "", "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", "", err
	}
	return buf.String(), w.FormDataContentType(), nil
}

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
		if part.FileName() != "" {
			files = append(files, part.FormName())
			continue
		}
		b, err := io.ReadAll(io.LimitReader(part, 1<<16))
		if err != nil {
			return nil, nil, false
		}
		fields.Add(part.FormName(), string(b))
	}
}
