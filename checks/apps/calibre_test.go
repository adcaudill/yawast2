package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// calibreSite is calibre's content server; vulnerable reads extra files
// outside the book's folder.
func calibreSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdb/cmd/export/0" {
			fmt.Fprint(w, "<html><head><title>calibre</title></head></html>")
			return
		}
		var args []any
		_ = json.NewDecoder(r.Body).Decode(&args)
		switch {
		case len(args) == 1 && args[0] == "all_ids":
			fmt.Fprint(w, `{"result": {"v": [3]}}`)
		case len(args) == 4 && args[0] == "extra_file" && args[1] == float64(3) && strings.HasSuffix(args[2].(string), "/etc/passwd") && vulnerable:
			fmt.Fprint(w, `{"result": "root:x:0:0:root:/root:/bin/bash\n"}`)
		default:
			fmt.Fprint(w, `{"err": "[Errno 2] No such file or directory"}`)
		}
	})
}

func TestCalibreExport(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(calibreSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CalibreExport{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleCalibreExport
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
