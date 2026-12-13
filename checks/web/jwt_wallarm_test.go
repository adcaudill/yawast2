package web_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestJWTWallarmSecrets: a token signed with a secret only wallarm's list
// has (its last one: the whole list is read) is cracked; one signed with a
// random secret isn't.
func TestJWTWallarmSecrets(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("jwt-secrets-wallarm.txt.gz")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	var last string
	n := 0
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		last = sc.Text()
		n++
	}
	if n < 50000 {
		t.Fatalf("only %d secrets in the list", n)
	}
	r := make([]byte, 32)
	_, _ = rand.Read(r)
	listed := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"7","exp":4102444800}`, last)
	random := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"8","exp":4102444800}`, hex.EncodeToString(r))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "listed", Value: listed, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "random", Value: random, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "<html><body>app</body></html>")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 2}, web.JWT{})
	f := enginetest.Find(rep, "http.jwt.weak-secret")
	if len(f) != 1 || f[0].Key != "cookie listed" || f[0].Evidence.Data["secret"] != last {
		for _, x := range f {
			t.Logf("%s: %v", x.Key, x.Evidence.Data)
		}
		t.Errorf("weak-secret findings: %d, want the listed token's alone", len(f))
	}
}
