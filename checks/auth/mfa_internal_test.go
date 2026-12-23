package auth

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestEditCode(t *testing.T) {
	t.Parallel()
	const form, js = "application/x-www-form-urlencoded", "application/json; charset=utf-8"
	for _, tt := range []struct {
		body, url, ct, key string
		want, wantURL      string // "" want: can't be done
	}{
		{"csrf=a%2Bb&code=123456&go=1", "http://t/x", form, "missing", "csrf=a%2Bb&go=1", "http://t/x"},
		{"csrf=a%2Bb&code=123456", "http://t/x", form, "empty", "csrf=a%2Bb&code=", "http://t/x"},
		{"code=123456", "http://t/x", form, "list", "code%5B%5D=", "http://t/x"},
		{"code=123456", "http://t/x", form, "null", "", ""},
		{"other=1", "http://t/x", form, "empty", "", ""},
		{`{"mfa":{"code":"123456"},"id":7}`, "http://t/x", js, "missing", `{"id":7,"mfa":{}}`, "http://t/x"},
		{`{"code":123456}`, "http://t/x", js, "null", `{"code":null}`, "http://t/x"},
		{`{"code":"123456"}`, "http://t/x", js, "list", `{"code":[]}`, "http://t/x"},
		{"", "http://t/x?code=123456&a=1", "", "empty", "", "http://t/x?code=&a=1"},
	} {
		b, u, ok := editCode([]byte(tt.body), tt.url, tt.ct, "123456", tt.key)
		if ok != (tt.wantURL != "") || (ok && (string(b) != tt.want || u != tt.wantURL)) {
			t.Errorf("%s %s of %q: %q %q %v", tt.ct, tt.key, tt.body, b, u, ok)
		}
	}
}

func TestSwapNamed(t *testing.T) {
	t.Parallel()
	a := &browser.Held{URL: "http://t/verify?uid=4", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		Body: []byte("who=ann%40x.test&code=111111&csrf_token=abc&session_id=s1&plan=a"), Cookie: "verify=ann; sid=1; user_session=q"}
	b := &browser.Held{URL: "http://t/verify?uid=5", Header: a.Header,
		Body: []byte("who=bob%40x.test&code=222222&csrf_token=def&session_id=s2&plan=b"), Cookie: "verify=bob; sid=2; user_session=r"}
	pa, pb := paramsOf(a), paramsOf(b)
	names := []string{"ann@x.test"}
	if got := swapNamed(pa.body, pb.body, names); !maps.Equal(got, map[string]string{"who": "bob@x.test"}) {
		t.Errorf("body %v", got)
	}
	if got := swapNamed(pa.query, pb.query, names); !maps.Equal(got, map[string]string{"uid": "5"}) {
		t.Errorf("query %v", got)
	}
	cookies := swapNamed(pa.cookies, pb.cookies, names)
	if got := swapCookies(a.Cookie, cookies); got != "verify=bob; sid=1; user_session=q" {
		t.Errorf("cookies %q", got)
	}
	if got := swapPairs(string(a.Body), map[string]string{"who": "bob@x.test"}); got != "who=bob%40x.test&code=111111&csrf_token=abc&session_id=s1&plan=a" {
		t.Errorf("pairs %q", got)
	}
}

func TestTokensIn(t *testing.T) {
	t.Parallel()
	got := tokensIn([]byte(`{"data":{"accessToken":"abcdefghijklmnopqrst","mfa_token":"zzzzzzzzzzzzzzzzzzzz","token":"short"},"user":"abcdefghijklmnopqrst"}`))
	if !slices.Equal(got, []string{"abcdefghijklmnopqrst"}) {
		t.Errorf("tokens %q", got)
	}
}

func TestSameKind(t *testing.T) {
	t.Parallel()
	u, _ := url.Parse("http://t/x")
	ex := func(body string) *httpx.Exchange {
		return &httpx.Exchange{Request: &http.Request{URL: u}, Response: &http.Response{StatusCode: 200, Header: http.Header{}}, Body: []byte(body)}
	}
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{`{"email":"a","id":1}`, `{"id":2,"email":"b"}`, true},
		{`{"email":"a","id":1}`, `{"error":"mfa required"}`, false},
		{"<title>Account</title><p>Ann</p>", "<title>Account</title><p>Bob</p>", true},
		{"<title>Account</title><p>Ann</p>", "<title>Verify it's you</title><p>Enter</p>", false},
		{`{"email":"a"}`, "<title>Sign in</title>", false},
	} {
		if got := sameKind(ex(tt.a), ex(tt.b)); got != tt.want {
			t.Errorf("%s, %s: %v", tt.a, tt.b, got)
		}
	}
	in, set := ex(`<form action="/login?next=x"><input name="u"><input type="password" name="p">`), ex(`<form method="post" action="/security/off"><input type="password" name="p">`)
	if formsOf(in) == formsOf(set) || formsOf(in) != formsOf(ex(`<form action="/login"><input name="u"><input type="password" name="p">`)) {
		t.Errorf("forms %q %q", formsOf(in), formsOf(set))
	}
	if !asksAgain(ex(`<input id="c" autocomplete="one-time-code">`)) || asksAgain(ex(`<input name="zip_code">`)) {
		t.Error("asksAgain")
	}
}
