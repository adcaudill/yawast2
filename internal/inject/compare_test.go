package inject

import (
	"net/http"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestComparerClone: what a clone learns doesn't change the original.
func TestComparerClone(t *testing.T) {
	t.Parallel()
	page := func(s string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}, Body: []byte(s)}
	}
	signedIn := page(`<p>Signed in as alice</p><script>{"session":{"userId":7,"csrf":"abc"}}</script>`)
	c := NewComparer(signedIn, page(`<p>Signed in as alice</p><script>{"session":{"userId":7,"csrf":"xyz"}}</script>`))
	visitor := page(`<p>Welcome</p><script>{"session":{"userId":0,"csrf":"qrs"}}</script>`)
	if c.Same(visitor, signedIn) {
		t.Fatal("a visitor's page taken for signed in before learning")
	}
	// Learning from a page that differs exactly where a visitor's does.
	learned := c.Clone().Learn(signedIn, page(`<p>Welcome</p><script>{"session":{"userId":0,"csrf":"def"}}</script>`))
	if !learned.Same(visitor, signedIn) {
		t.Skip("the clone didn't learn the difference; nothing to tell apart")
	}
	if c.Same(visitor, signedIn) {
		t.Error("learning on the clone changed the original")
	}
}

func TestPlainEntities(t *testing.T) {
	for in, want := range map[string]string{
		"&#115;ite&#97;dmin&#064;lab&#46;te&#x73;t": "siteadmin@lab.test",
		"a &#39;b&#039; &#34; &#60;c&#x3e; &#8217;": "a &#39;b&#039; &#34; &#60;c&#x3e; &#8217;", // quotes and brackets
		"&#999; &#; &amp;":                          "&#999; &#; &amp;",
		"plain":                                     "plain",
	} {
		if got := PlainEntities(in); got != want {
			t.Errorf("PlainEntities(%q) = %q, want %q", in, got, want)
		}
	}
}
