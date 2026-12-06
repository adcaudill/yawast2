package engine_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func client(t *testing.T) *httpx.Client {
	t.Helper()
	c, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestResolveTarget(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/en/", http.StatusFound) // only the path changes: not followed
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer final.Close()
	// A redirect to the same host on another port: a different origin on the
	// same site, as from http:// to https://.
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+r.URL.Path, http.StatusMovedPermanently) //nolint:gosec // the redirect under test
	}))
	defer first.Close()
	offsite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	}))
	defer offsite.Close()

	u, _ := url.Parse(first.URL + "/")
	got, rec := engine.ResolveTarget(context.Background(), client(t), u)
	if got.String() != final.URL+"/" || rec == nil || len(rec.Hops) != 1 {
		t.Errorf("followed: %v %+v", got, rec)
	}

	u, _ = url.Parse(final.URL + "/")
	if got, rec := engine.ResolveTarget(context.Background(), client(t), u); got != u || rec != nil {
		t.Errorf("a path redirect is not followed: %v %+v", got, rec)
	}

	u, _ = url.Parse(offsite.URL + "/")
	got, rec = engine.ResolveTarget(context.Background(), client(t), u)
	if got != u || rec == nil || rec.Offsite != "https://elsewhere.example/" {
		t.Errorf("offsite: %v %+v", got, rec)
	}
}

func TestResolveTargetHTTPSFallback(t *testing.T) {
	// An http:// URL on a port with nothing listening falls back only for the
	// default port; a non-default port is left as given.
	u, _ := url.Parse("http://127.0.0.1:1/")
	if got, rec := engine.ResolveTarget(context.Background(), client(t), u); got != u || rec != nil {
		t.Errorf("%v %+v", got, rec)
	}
}

func TestResolveTargetKeepsHost(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer final.Close()
	// A path redirect first, then another origin of the same host: the
	// origin is followed, the path is not.
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/home" {
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		http.Redirect(w, r, final.URL+"/home", http.StatusMovedPermanently)
	}))
	defer first.Close()
	u, _ := url.Parse(first.URL + "/app?x=1")
	got, rec := engine.ResolveTarget(context.Background(), client(t), u)
	if got.String() != final.URL+"/app?x=1" || rec == nil || len(rec.Hops) != 1 {
		t.Errorf("followed: %v %+v", got, rec)
	}

	// Another host name (an identity provider on the same domain) is not
	// followed: localhost is not 127.0.0.1.
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:1/oauth/authorize?client_id=x", http.StatusFound)
	}))
	defer login.Close()
	u, _ = url.Parse(login.URL + "/")
	got, rec = engine.ResolveTarget(context.Background(), client(t), u)
	if got != u || rec == nil || rec.Offsite == "" {
		t.Errorf("another host: %v %+v", got, rec)
	}
}
