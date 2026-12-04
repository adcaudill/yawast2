package wordlist

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	got := Parse([]byte("admin\n  /backup/ \r\n# comment\n\nadmin\n.env\n"))
	if want := []string{"admin", "backup", ".env"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestEmbedded(t *testing.T) {
	if f, d := len(Files()), len(Dirs()); f < 14000 || d < 21000 {
		t.Errorf("embedded lists: %d files, %d dirs", f, d)
	}
}
