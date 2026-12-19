package xxe

import "testing"

// TestValueWithEntity: a parameter's document gets the DOCTYPE after any
// XML declaration and the entity in its first leaf, or inside a
// self-closing root; values that aren't documents give no root.
func TestValueWithEntity(t *testing.T) {
	for _, tt := range []struct{ in, root, want string }{
		{`<TermQuery fieldName="id">1</TermQuery>`, "TermQuery",
			`<!DOCTYPE TermQuery [<!ENTITY ywxxe SYSTEM "file:///x">]><TermQuery fieldName="id">&ywxxe;</TermQuery>`},
		{`<a/>`, "a", `<!DOCTYPE a [<!ENTITY ywxxe SYSTEM "file:///x">]><a>&ywxxe;</a>`},
		{`<?xml version="1.0"?><q><t>x</t></q>`, "q", `<?xml version="1.0"?><!DOCTYPE q [<!ENTITY ywxxe SYSTEM "file:///x">]><q><t>&ywxxe;</t></q>`},
		{`<s:Envelope xmlns:s="urn:x"><s:Body>v</s:Body></s:Envelope>`, "s:Envelope",
			`<!DOCTYPE s:Envelope [<!ENTITY ywxxe SYSTEM "file:///x">]><s:Envelope xmlns:s="urn:x"><s:Body>&ywxxe;</s:Body></s:Envelope>`},
	} {
		root := xmlRoot(tt.in)
		if root != tt.root {
			t.Errorf("%s: root %q", tt.in, root)
			continue
		}
		if got := valueWithEntity(tt.in, root, "file:///x"); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.in, got, tt.want)
		}
	}
	for _, v := range []string{"lamp", "a < b", "<b>bold</b> text", `<!DOCTYPE x []><x/>`, "1 <2"} {
		if r := xmlRoot(v); r != "" {
			t.Errorf("%q: root %q", v, r)
		}
	}
}
