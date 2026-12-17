// Package output renders scan results. Writers observe the scan as it runs
// (for streaming formats) and render the final report when it completes.
package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// Writer renders a scan. OnEvent may be called concurrently.
type Writer interface {
	OnEvent(finding.Event)
	Finish(*finding.Report) error
}

// Formats lists supported output formats.
var Formats = []string{"text", "json", "jsonl", "sarif", "markdown", "junit", "html", "pdf"}

// New returns a writer for the named format.
func New(format string, w io.Writer) (Writer, error) {
	switch strings.ToLower(format) {
	case "text":
		return &textWriter{w: w, color: useColor(w)}, nil
	case "json":
		return &jsonWriter{w: w}, nil
	case "jsonl":
		return &jsonlWriter{w: w}, nil
	case "sarif":
		return &sarifWriter{w: w}, nil
	case "markdown", "md":
		return &markdownWriter{w: w}, nil
	case "junit":
		return &junitWriter{w: w}, nil
	case "html":
		return &htmlWriter{w: w}, nil
	case "pdf":
		return &pdfWriter{w: w}, nil
	}
	return nil, fmt.Errorf("unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
}

// dangerousLevel is the report level whose scans allowed checks that can
// disrupt the target; dangerousNote says so in human-readable output.
const (
	dangerousLevel = "dangerous"
	dangerousNote  = "this scan ran at --level dangerous, which allows checks that confirm a vulnerability by " +
		"triggering it and can disrupt the target; it is meant only for test and lab systems"
)
