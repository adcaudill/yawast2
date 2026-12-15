package web

import (
	"crypto/aes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestECBRepeats(t *testing.T) {
	t.Parallel()
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	c, _ := aes.NewCipher(key)
	// A session record with a repeated 16-byte field, encrypted block by
	// block (ECB).
	plain := []byte("user=alice;;;;;;role=user;;;;;;;role=user;;;;;;;exp=1767225600;;;;")
	plain = plain[:len(plain)/16*16]
	ecb := make([]byte, len(plain))
	for i := 0; i < len(plain); i += 16 {
		c.Encrypt(ecb[i:i+16], plain[i:i+16])
	}
	random := make([]byte, 64)
	_, _ = rand.Read(random)
	for _, tt := range []struct {
		name, v string
		want    bool
	}{
		{"ECB, Base64", base64.StdEncoding.EncodeToString(ecb), true},
		{"ECB, hex", hex.EncodeToString(ecb), true},
		{"ECB, URL Base64 unpadded", base64.RawURLEncoding.EncodeToString(ecb), true},
		{"random", base64.StdEncoding.EncodeToString(random), false},
		{"zero padding repeats", base64.StdEncoding.EncodeToString(make([]byte, 64)), false},
		{"text", "session-0123456789abcdef0123456789abcdef", false},
		{"too short", base64.StdEncoding.EncodeToString(ecb[:32]), false},
	} {
		if n, _ := ecbRepeats(tt.v); (n > 0) != tt.want {
			t.Errorf("%s: %d blocks reported, want %v", tt.name, n, tt.want)
		}
	}
}
