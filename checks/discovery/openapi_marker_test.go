package discovery

import "testing"

func TestOpenAPIMarker(t *testing.T) {
	t.Parallel()
	for doc, want := range map[string]bool{
		`{"openapi": "3.0.3", "info": {}}`:                    true,
		"openapi: 3.1.0\ninfo:\n  title: x":                   true,
		`{"info":{"title":"x"},"openapi":"3.0.3","paths":{}}`: true, // keys sorted (Flask's jsonify)
		`{"info":{"title":"x"},"swagger":"2.0"}`:              true,
		`{"note": "see our openapi docs"}`:                    false,
	} {
		if got := openAPIMarker.MatchString(doc); got != want {
			t.Errorf("%s: %v", doc, got)
		}
	}
}
