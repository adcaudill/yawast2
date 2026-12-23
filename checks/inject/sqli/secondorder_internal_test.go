package sqli

import (
	"net/http"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestSeedAsShown: a page that shows a stored value is the same page with
// the quotes doubled, however it writes them, and whatever it does to the
// email address beside it; one that lost its own text isn't.
func TestSeedAsShown(t *testing.T) {
	const m = "ywabcdef"
	sd := &soSeed{marker: m, value: m + "'" + m + `"` + m, balanced: m + "''" + m + `""` + m}
	r := &soRun{subs: []*soSub{{seeds: []*soSeed{sd}}}, strip: []string{sd.value, sd.balanced}}
	page := func(email, shown, rest string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: http.StatusOK},
			Body: []byte("<h1>Comments</h1>\n<p>One</p>\n<p>Two</p>\n<a href=\"mailto:" + email + "\">" + email + "</a>\n<b>" + shown + "</b>\n" + rest)}
	}
	// One address, as WordPress's antispambot might write it each time.
	mails := []string{"s&#105;te@lab.test", "&#115;ite&#064;lab.test", "sit&#101;@l&#097;b.test", "site@lab&#046;te&#115;t"}
	const own = "<p>Three posts</p>"
	for name, show := range map[string]func(string) string{
		"curly":         strings.NewReplacer("''", "&#8221;", "'", "&#8217;", `"`, "&#8221;").Replace,
		"curly, UTF-8":  strings.NewReplacer("''", "\u201d", "'", "\u2019", `"`, "\u201d").Replace,
		"dropped":       strings.NewReplacer("'", "", `"`, "").Replace,
		"half dropped":  strings.NewReplacer("'", "&#039;", `"`, "").Replace,
		"escaped twice": strings.NewReplacer("'", "&amp;#039;", `"`, "&amp;quot;").Replace,
		"JSON":          strings.NewReplacer("'", `\u0027`, `"`, `\"`).Replace,
	} {
		s, b1, b2 := page(mails[0], show(sd.value), own), page(mails[1], show(sd.balanced), own), page(mails[2], show(sd.balanced), own)
		cmp := r.comparer(b1, b2)
		if !cmp.Same(s, b1) {
			t.Errorf("%s: the seed's page differs from the doubled value's", name)
		}
		broken := page(mails[3], show(sd.value), "<p>No posts</p>")
		if cmp.Same(broken, b1) || cmp.onlyScanContent(broken, b1) {
			t.Errorf("%s: a page that lost its text passed for the same", name)
		}
	}
}
