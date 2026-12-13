package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestHSTSObservation(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/", page("<html>hi</html>", "Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"))
	obs := enginetest.Observations(scan(t, mux, true, Headers{}), "hsts")
	if len(obs) != 1 || obs[0].Data["max_age"] != "31536000" || obs[0].Data["include_subdomains"] != "true" || obs[0].Data["preload"] != "true" {
		t.Errorf("hsts: %+v", obs)
	}
}

func TestMethodsObservation(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "no", http.StatusMethodNotAllowed)
			return
		}
		fmt.Fprint(w, "<html>hi</html>")
	})
	rep := scan(t, h, false, Methods{})
	obs := enginetest.Observations(rep, "http.methods")
	if len(obs) != 1 || strings.Join(obs[0].Items, ",") != "GET,HEAD,POST,OPTIONS" {
		t.Errorf("methods: %+v", obs)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("no risky methods, so no findings: %v", enginetest.RuleIDs(rep))
	}
}

func TestScriptObservations(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/", page(`<html><script src="/js/app.js"></script>
<script src="https://cdn.example.com/libs/jquery/3.7.1/jquery.min.js"></script>
<script src="https://analytics.example.net/a.js?id=1"></script></html>`))
	mux.HandleFunc("/js/app.js", page("var a = 1;", "Content-Type", "text/javascript"))
	rep := scan(t, mux, false, JSLibraries{})
	third := enginetest.Observations(rep, "third-party.scripts")
	if len(third) != 1 || len(third[0].Items) != 2 ||
		third[0].Data["origins"] != "https://analytics.example.net, https://cdn.example.com" {
		t.Errorf("third-party scripts: %+v", third)
	}
	tech := enginetest.Observations(rep, "technology")
	if len(tech) != 1 || tech[0].Subject != "jquery" || tech[0].Value != "3.7.1" || tech[0].Data["category"] != "library" {
		t.Errorf("libraries: %+v", tech)
	}
}
