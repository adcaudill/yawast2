package browser

import (
	"net/url"
	"testing"

	"github.com/chromedp/cdproto/network"
)

// TestCookieHeader: a host's cookies whatever their path (WordPress's
// session is Path=/wp-admin), one per name, the most specific path's, and
// Secure ones only over HTTPS or to this machine.
func TestCookieHeader(t *testing.T) {
	all := []*network.Cookie{
		{Name: "wordpress_logged_in_x", Value: "a", Domain: "example.com", Path: "/"},
		{Name: "wordpress_x", Value: "b", Domain: "example.com", Path: "/wp-admin"},
		{Name: "theme", Value: "root", Domain: ".example.com", Path: "/"},
		{Name: "theme", Value: "admin", Domain: ".example.com", Path: "/wp-admin"},
		{Name: "other", Value: "c", Domain: "other.test", Path: "/"},
		{Name: "secure", Value: "d", Domain: "example.com", Path: "/", Secure: true},
	}
	for _, tt := range []struct{ url, want string }{
		{"https://www.example.com/", "wordpress_x=b; theme=admin; wordpress_logged_in_x=a; secure=d"},
		{"http://example.com/", "wordpress_x=b; theme=admin; wordpress_logged_in_x=a"},
	} {
		u, _ := url.Parse(tt.url)
		if got, _, _ := cookieHeader(u, all); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.url, got, tt.want)
		}
	}
}
