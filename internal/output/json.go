package output

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/adcaudill/yawast2/pkg/finding"
)

type jsonWriter struct{ w io.Writer }

func (*jsonWriter) OnEvent(finding.Event) {}

func (j *jsonWriter) Finish(r *finding.Report) error {
	enc := json.NewEncoder(j.w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// jsonlWriter streams one JSON event per line as the scan progresses, which
// suits long scans, log pipelines, and agents that act on partial results.
type jsonlWriter struct {
	mu  sync.Mutex
	w   io.Writer
	err error
}

func (j *jsonlWriter) OnEvent(ev finding.Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.err == nil {
		j.err = json.NewEncoder(j.w).Encode(ev)
	}
}

func (j *jsonlWriter) Finish(*finding.Report) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.err
}
