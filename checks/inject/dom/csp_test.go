package dom_test

import (
	"crypto/sha256"
	"encoding/base64"
)

func cspHash(script string) string {
	sum := sha256.Sum256([]byte(script))
	return base64.StdEncoding.EncodeToString(sum[:])
}
