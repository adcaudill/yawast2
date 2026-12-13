package auth

import "testing"

func TestLDAPNames(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ user, control, wildcard, escaped string }{
		{"alice", "alic", "alic*", `\61lice`},
		{"alice@example.org", "alic@example.org", "alic*@example.org", `\61lice@example.org`},
		{"J.Smith", "J.Smit", "J.Smit*", `\4a.Smith`},
	} {
		c, w, e, ok := ldapNames(tt.user)
		if !ok || c != tt.control || w != tt.wildcard || e != tt.escaped {
			t.Errorf("%s: %q %q %q %v", tt.user, c, w, e, ok)
		}
	}
	for _, user := range []string{"al", "a*b", "(admin)", `a\b`, "1@x.org"} {
		if _, _, _, ok := ldapNames(user); ok {
			t.Errorf("%s: names made", user)
		}
	}
}
