package tlsx

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // as the lists are built
	"encoding/hex"
	"fmt"
	"testing"
)

func TestWeakKeys(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	sum := sha1.Sum(fmt.Appendf(nil, "Modulus=%X\n", weak.N)) //nolint:gosec // as above
	list := "# comment\n" + hex.EncodeToString(sum[10:]) + "\n0000000000000000beef\n"
	w, err := ParseWeakKeys([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	if w.Len() != 2 || !w.Has(&weak.PublicKey) || w.Has(&other.PublicKey) {
		t.Errorf("len %d, weak %v, other %v", w.Len(), w.Has(&weak.PublicKey), w.Has(&other.PublicKey))
	}
	if _, err := ParseWeakKeys([]byte("# nothing\n")); err == nil {
		t.Error("an empty list was accepted")
	}
}
