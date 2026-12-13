package httpx

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestLegacyServer: a server that offers only RSA key exchange, as old
// appliances do, which Go's defaults leave out, is reached.
func TestLegacyServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, MaxVersion: tls.VersionTLS12} //nolint:gosec // the legacy server under test
	srv.StartTLS()
	defer srv.Close()
	opts := DefaultOptions()
	opts.InsecureSkipVerify = true
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if ex, err := c.Get(context.Background(), srv.URL+"/"); err != nil || string(ex.Body) != "ok" {
		t.Fatalf("%v %v", ex, err)
	}
}
