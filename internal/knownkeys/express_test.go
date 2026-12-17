package knownkeys

import "testing"

// Values cookie-signature 1.2 and keygrip 1.1 produced.
func TestExpress(t *testing.T) {
	for v, key := range map[string]string{
		"s:abc123XYZ.Hu+/QcWB2sbFKm1BJ0spZRaNyi+Hb4YSoHWoi6o1Zbg":         "keyboard cat",
		"s%3Aabc123XYZ.Hu%2B%2FQcWB2sbFKm1BJ0spZRaNyi%2BHb4YSoHWoi6o1Zbg": "keyboard cat",
		"s:hello.JFAKmkvZpEdNa8ULR0e7Ir/MUNNfGqldnaVGOqvnwsU":             "my secret here",
	} {
		if m, ok := ExpressSigned(v); !ok || m.Key.Secret != key {
			t.Errorf("%s: %+v %v", v, m, ok)
		}
	}
	if _, ok := ExpressSigned("s:abc123XYZ.Hu+/QcWB2sbFKm1BJ0spZRaNyi+Hb4YSoHWoi6o2Zbg"); ok {
		t.Error("a wrong signature verified")
	}
	if m, ok := ExpressKeygrip("session", "eyJhIjoxfQ==", "UnrWFWXg_7LPJE9wHI-xkA0L-Sk"); !ok || m.Key.Secret != "key1" {
		t.Errorf("keygrip: %+v %v", m, ok)
	}
}
