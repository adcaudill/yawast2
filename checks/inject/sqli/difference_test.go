package sqli

import "testing"

func TestDifference(t *testing.T) {
	t.Parallel()
	page := func(mid string) string {
		return "<html>\n<h1>Users</h1>\n" + mid + "\n<footer>x</footer>\n</html>"
	}
	a, b := difference(page("<p>alice: admin</p>"), page("<p>No such user.</p>"))
	if a != "<p>alice: admin</p>" || b != "<p>No such user.</p>" {
		t.Errorf("got %q, %q", a, b)
	}
	// Echoed payloads are not the difference.
	a, b = difference(page("You searched for X1"), page("You searched for Y22"), "X1", "Y22")
	if a != "" || b != "" {
		t.Errorf("echo: %q, %q", a, b)
	}
}
