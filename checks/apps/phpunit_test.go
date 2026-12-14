package apps

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var phpEchoProduct = regexp.MustCompile(`echo 'yw'\.\((\d+)\*(\d+)\);`)

// phpunitSite serves a Composer project under /shop/: eval-stdin.php runs
// the posted code (vulnerable), or reads php://stdin and does nothing
// (fixed).
func phpunitSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/7.0.33")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/shop/index.php">Shop</a></body></html>`)
		case "/shop/index.php":
			fmt.Fprint(w, `<html><body>Shop</body></html>`)
		case "/shop/" + phpunitEval:
			b, _ := io.ReadAll(r.Body)
			if m := phpEchoProduct.FindStringSubmatch(string(b)); vulnerable && r.Method == http.MethodPost && m != nil {
				a, _ := strconv.Atoi(m[1])
				c, _ := strconv.Atoi(m[2])
				fmt.Fprintf(w, "yw%d", a*c)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

func TestPHPUnitEval(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		rep := run(t, phpunitSite(vulnerable), PHPUnitEval{})
		var got []string
		for _, f := range rep.Findings {
			if f.RuleID == rulePHPUnitEval {
				got = append(got, f.Location.URL)
			}
		}
		if vulnerable && (len(got) != 1 || !strings.HasSuffix(got[0], "/shop/"+phpunitEval)) {
			t.Errorf("vulnerable: %v", got)
		}
		if !vulnerable && len(got) != 0 {
			t.Errorf("fixed: %v", got)
		}
	}
}
