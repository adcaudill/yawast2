package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var druidJSProduct = regexp.MustCompile(`yw:"(yawast-[0-9a-f]+)-"\+\((\d+)\*(\d+)\)`)

// druidSite is the Druid router: the console, /status, and the sampler,
// which runs the parser's function when the spec may turn JavaScript on
// (vulnerable) and refuses it otherwise.
func druidSite(version string, vulnerable bool, sampled *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/unified-console.html", http.StatusFound)
		case "/unified-console.html":
			fmt.Fprint(w, `<html><head><title>Apache Druid</title><meta name="description" content="Apache Druid console" /></head></html>`)
		case "/status":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"version":%q,"modules":[{"name":"org.apache.druid.common.aws.AWSModule"}]}`, version)
		case "/druid/indexer/v1/sampler":
			sampled.Add(1)
			var spec struct {
				Spec struct {
					DataSchema struct {
						Parser struct {
							ParseSpec map[string]any `json:"parseSpec"`
						} `json:"parser"`
					} `json:"dataSchema"`
				} `json:"spec"`
			}
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &spec)
			ps := spec.Spec.DataSchema.Parser.ParseSpec
			_, enables := ps[""]
			m := druidJSProduct.FindStringSubmatch(fmt.Sprint(ps["function"]))
			if !vulnerable || !enables || m == nil {
				http.Error(w, `{"error":"Failed to sample data: JavaScript is disabled"}`, http.StatusBadRequest)
				return
			}
			a, _ := strconv.Atoi(m[2])
			c, _ := strconv.Atoi(m[3])
			fmt.Fprintf(w, `{"numRowsRead":1,"data":[{"parsed":{"yw":"%s-%d"}}]}`, m[1], a*c)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestDruid(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version     string
		vulnerable  bool
		want        int
		wantSampled int32
	}{
		{"0.20.0", true, 1, 1},
		{"0.20.0", false, 0, 1}, // JavaScript stays off (patched build)
		{"0.20.1", false, 0, 0}, // ruled out by /status: nothing sent
	} {
		var sampled atomic.Int32
		srv := httptest.NewServer(druidSite(tt.version, tt.vulnerable, &sampled))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20}, Druid{})
		srv.Close()
		n := 0
		for _, f := range rep.Findings {
			if f.RuleID == ruleDruidJS {
				n++
			}
		}
		if n != tt.want || sampled.Load() != tt.wantSampled {
			t.Errorf("%s vulnerable=%v: %d findings, sampler called %d times", tt.version, tt.vulnerable, n, sampled.Load())
		}
	}
}
