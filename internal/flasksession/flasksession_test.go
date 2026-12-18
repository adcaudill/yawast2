package flasksession

import "testing"

// Cookies Flask 3.1 signed with "secret": plain, and compressed.
const (
	plain      = "eyJjYXJ0IjpbXSwidXNlcl9pZCI6MX0.ayPVDA.jmt7m3VE5Q_CzgK-aZMKxpH4-xQ"
	compressed = ".eJyrVkpUslKqGCZAqRYAvw9f3A.ayPVDA.p1M2oSu2g-8fpG1C-Sao1mFU9yQ"
)

func TestFlaskSession(t *testing.T) {
	for _, v := range []string{plain, compressed} {
		c, ok := Parse(v)
		if !ok {
			t.Fatalf("%s: not parsed", v)
		}
		if k, ok := c.Key([]string{"changeme", "secret"}); !ok || k != "secret" {
			t.Errorf("%s: key %q %v", v, k, ok)
		}
		if c.Signed("Secret") {
			t.Errorf("%s: signed by the wrong key", v)
		}
	}
	// Superset's default before 1.4.1: control characters and backslashes.
	old, _ := Parse("eyJ1c2VyX2lkIjoiMSJ9.ayPVmw._xebhS0UdMfT_F45rfO7ka_JQHA")
	if k, ok := old.Known(); !ok || k.Product != "superset" || k.Source != "Apache Superset's default before 1.4.1" {
		t.Errorf("Superset's old default: %+v %v", k, ok)
	}
	if c, _ := Parse(plain); string(c.Data()) != `{"cart":[],"user_id":1}` {
		t.Errorf("data %s", c.Data())
	}
	for _, v := range []string{"abc", "a.b.c", "eyJhIjoxfQ.x.notasig", "1234567890abcdef"} {
		if _, ok := Parse(v); ok {
			t.Errorf("%q parsed as a Flask session", v)
		}
	}
}
