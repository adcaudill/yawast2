package tlsprobe

import (
	"bytes"
	"testing"
)

func TestTicketKeyName(t *testing.T) {
	t.Parallel()
	name := bytes.Repeat([]byte{0xAB}, 16)
	ticket := append(append(name, make([]byte, 16+40)...), make([]byte, 32)...)
	if got := TicketKeyName(ticket); !bytes.Equal(got, name) {
		t.Errorf("name %x", got)
	}
	if TicketKeyName(make([]byte, 40)) != nil {
		t.Error("a ticket too short for the format has no key name")
	}
	k := (&TicketKey{}).compare([][]byte{name, name})
	if k.Varies || !bytes.Equal(k.Name, name) {
		t.Errorf("same names: %+v", k)
	}
	if k := (&TicketKey{}).compare([][]byte{name, bytes.Repeat([]byte{1}, 16)}); !k.Varies || k.Name != nil {
		t.Errorf("different names: %+v", k)
	}
	if k := (&TicketKey{}).compare([][]byte{nil, nil}); !k.Varies {
		t.Errorf("no names: %+v", k)
	}
}
