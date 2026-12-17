package browser

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/certtest"
)

// TestClientCertBrowser: the browser reaches a server that requires a
// client certificate, through the local proxy that presents it (Chrome
// can't take one itself), loopback target included.
func TestClientCertBrowser(t *testing.T) {
	t.Parallel()
	ca := certtest.NewCA("lab CA")
	client, _, _ := ca.Issue("lab-client", false)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html><body><p id=who>"+r.TLS.PeerCertificates[0].Subject.CommonName+"</p></body></html>")
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool}
	srv.StartTLS()
	defer srv.Close()
	pool := NewPool(Config{ClientCert: &client, ClientCertFor: func(h string) bool { return h == "127.0.0.1" }})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	ctx := context.Background()
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tab.Close()
	if err := tab.Navigate(ctx, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	who, err := Evaluate[string](tab, `document.getElementById('who') ? document.getElementById('who').textContent : document.body.innerText`)
	if err != nil || !strings.Contains(who, "lab-client") {
		t.Errorf("page %q, %v", who, err)
	}
}
