package scan

import "testing"

func TestParseHeadersForms(t *testing.T) {
	t.Parallel()
	h, err := parseHeaders([]string{"X-Key: a:b", "X-Old=c:d", "Authorization: Bearer x=y"})
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("X-Key") != "a:b" || h.Get("X-Old") != "c:d" || h.Get("Authorization") != "Bearer x=y" {
		t.Errorf("%v", h)
	}
	for _, bad := range []string{"novalue", "bad name: x", "=x"} {
		if _, err := parseHeaders([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
