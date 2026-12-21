package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestManageEngineSDP(t *testing.T) {
	t.Parallel()
	all := "[app.manageengine-sdp.cve-2019-8394 app.manageengine-sdp.cve-2021-37415 app.manageengine-sdp.cve-2021-44077]"
	for build, want := range map[int]string{
		10011: all,
		11301: "[app.manageengine-sdp.cve-2021-37415 app.manageengine-sdp.cve-2021-44077]",
		11305: "[app.manageengine-sdp.cve-2021-44077]",
		11306: "[]",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `<html><head><title>ManageEngine ServiceDesk Plus</title><link href="/style/select2.css?%d"/></head></html>`, build)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, ManageEngineSDP{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != want {
			t.Errorf("%d: %v, want %s", build, got, want)
		}
	}
}
