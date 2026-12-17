package httpx

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/adcaudill/yawast2/internal/certtest"
)

// TestClientCert: the certificate is loaded (PEM in one file or two, and
// PKCS#12), presented to the hosts it's for whatever CAs the server names,
// and not presented for anonymous requests, other hosts, or an override.
func TestClientCert(t *testing.T) {
	t.Parallel()
	ca, other := certtest.NewCA("lab CA"), certtest.NewCA("another CA")
	client, certPEM, keyPEM := ca.Issue("lab-client", false)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p12, _ := pkcs12.Modern.Encode(client.PrivateKey, client.Leaf, nil, "pw")
	for _, tc := range []struct{ name, cert, key, pw string }{
		{"two PEM files", write("c.pem", certPEM), write("k.pem", keyPEM), ""},
		{"one PEM file", write("both.pem", append(append([]byte{}, certPEM...), keyPEM...)), "", ""},
		{"PKCS#12", write("c.p12", p12), "", "pw"},
	} {
		c, err := LoadClientCert(tc.cert, tc.key, tc.pw)
		if err != nil || c.Leaf == nil || c.Leaf.Subject.CommonName != "lab-client" {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := LoadClientCert(write("c2.p12", p12), "", "wrong"); err == nil {
		t.Error("a wrong PKCS#12 password taken")
	}
	enc := write("enc.pem", append(append([]byte{}, certPEM...), []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")...))
	if _, err := LoadClientCert(enc, "", ""); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("encrypted key: %v", err)
	}

	// A server that names another CA (Go wouldn't send the certificate on
	// its own) and says which certificate it got.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			_, _ = io.WriteString(w, "none")
			return
		}
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, ClientCAs: other.Pool}
	srv.StartTLS()
	defer srv.Close()
	opts := DefaultOptions()
	opts.ClientCert = &client
	opts.ClientCertFor = func(h string) bool { return h == "127.0.0.1" }
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	get := func(ctx context.Context, u string) string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		ex, err := c.Do(req)
		if err != nil {
			return err.Error()
		}
		return string(ex.Body)
	}
	ctx := context.Background()
	if got := get(ctx, srv.URL); got != "lab-client" {
		t.Errorf("as the scan: %q", got)
	}
	if got := get(Anonymous(ctx), srv.URL); got != "none" {
		t.Errorf("anonymous: %q", got)
	}
	if got := get(WithClientCert(ctx, nil), srv.URL); got != "none" {
		t.Errorf("no certificate: %q", got)
	}
	untrusted, _, _ := other.Issue("someone-else", false)
	if got := get(WithClientCert(ctx, &untrusted), srv.URL); got != "someone-else" {
		t.Errorf("another certificate: %q", got)
	}
	if got := get(ctx, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)); got != "none" {
		t.Errorf("a host it isn't for: %q", got)
	}
}
