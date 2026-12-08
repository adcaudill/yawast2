package recon

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestProxyHeadersInTrace(t *testing.T) {
	echo := []byte("TRACE / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: yawast\r\nX-Forwarded-For: 203.0.113.9\r\nVia: 1.1 edge\r\nAccept: */*\r\n\r\n")
	if got := proxyHeaders(echo); fmt.Sprint(got) != "[Via X-Forwarded-For]" {
		t.Errorf("got %v", got)
	}
	if got := proxyHeaders([]byte("TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n")); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

// TestProxyTrace: a server whose TRACE echo shows a proxy's headers.
func TestProxyTrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodTrace {
			w.Header().Set("Content-Type", "message/http")
			fmt.Fprint(w, "TRACE / HTTP/1.1\r\nHost: example.test\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n")
			return
		}
		w.Header().Set("Server", "nginx/1.27.5")
		http.Error(w, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.27.5</center></body></html>", 404)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Proxy{})
	obs := enginetest.Observations(rep, "proxy")
	if len(obs) != 1 || obs[0].Value != "reverse proxy" || obs[0].Data["origin"] != "nginx" ||
		!strings.Contains(strings.Join(obs[0].Items, "; "), "TRACE echoed headers a proxy added: X-Forwarded-For") {
		t.Errorf("observation %+v", obs)
	}
}
