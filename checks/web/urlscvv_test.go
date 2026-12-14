package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestCardSecurityCodeInURL(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, value, want string }{
		{"cvv", "123", "card security code"}, {"cvc2", "4821", "card security code"}, {"security_code", "987", "card security code"},
		{"cvv", "12", ""}, {"security_code", "482911", ""}, {"cvc", "abc", ""}, {"cid", "1234", ""},
	} {
		if got, _ := classify(c.name, c.value); got != c.want {
			t.Errorf("%s=%s: %q, want %q", c.name, c.value, got, c.want)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(`<a href="/checkout/confirm?order=88412&cvv=123">confirm</a> <a href="/shop?cid=1234">category</a>`)(w, nil)
	})
	mux.Handle("/", page("<p>ok</p>"))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, URLs{})
	fs := enginetest.Find(rep, ruleCardCodeURL)
	if len(fs) != 1 || fs[0].Location.Parameter != "cvv" || strings.Contains(fs[0].Evidence.Highlight, "123") {
		t.Errorf("%+v", fs)
	}
}
