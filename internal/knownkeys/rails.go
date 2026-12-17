package knownkeys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // Rails derives keys and signs with SHA-1
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"net/url"
	"strings"
	"sync"
)

// RailsKeys are secret_key_base (and, for Rails 3, secret_token) values
// Rails projects ship in their example configuration.
var RailsKeys = []Key{
	{"replace_with_lengthy_secure_hex", "Chatwoot's .env.example"},
	{"secret-value", "Maybe's .env.example"},
	{"REPLACE_ME_NOW!", "Huginn's .env.example (APP_SECRET_TOKEN, its secret_key_base)"},
}

// railsDerived caches each key's derived keys (PBKDF2, 1000 iterations,
// is the costly part).
type railsDerived struct {
	gcmSHA1, gcmSHA256, cbcSign []byte
}

var (
	railsOnce sync.Once
	railsKeys []railsDerived
)

func derive(secret string, h func() hash.Hash, salt string, n int) []byte {
	k, _ := pbkdf2.Key(h, secret, []byte(salt), 1000, n)
	return k
}

func railsKeyring() []railsDerived {
	railsOnce.Do(func() {
		for _, k := range RailsKeys {
			railsKeys = append(railsKeys, railsDerived{
				gcmSHA1:   derive(k.Secret, sha1.New, "authenticated encrypted cookie", 32),
				gcmSHA256: derive(k.Secret, sha256.New, "authenticated encrypted cookie", 32),
				cbcSign:   derive(k.Secret, sha1.New, "signed encrypted cookie", 64),
			})
		}
	})
	return railsKeys
}

// RailsSession verifies a Rails session cookie against the known keys, in
// each format Rails has used: AES-256-GCM ("data--iv--tag", 5.2 and
// later, keys derived with SHA-1 or, from 7.0, SHA-256); AES-256-CBC
// signed with HMAC-SHA1 ("data--digest", 4.0 to 5.1); and Rails 3's
// cookie signed with secret_token itself.
func RailsSession(v string) (Match, bool) {
	if u, err := url.PathUnescape(v); err == nil {
		v = u
	}
	parts := strings.Split(v, "--")
	keys := railsKeyring()
	switch len(parts) {
	case 3: // GCM
		data, err1 := base64.StdEncoding.Strict().DecodeString(parts[0])
		iv, err2 := base64.StdEncoding.Strict().DecodeString(parts[1])
		tag, err3 := base64.StdEncoding.Strict().DecodeString(parts[2])
		if err1 != nil || err2 != nil || err3 != nil || len(tag) != 16 || len(iv) != 12 {
			return Match{}, false
		}
		for i, d := range keys {
			for _, k := range [][]byte{d.gcmSHA256, d.gcmSHA1} {
				if gcmOpens(k, iv, data, tag) {
					return Match{Key: RailsKeys[i], Scheme: "Rails encrypted cookie (AES-256-GCM, key from secret_key_base)"}, true
				}
			}
		}
	case 2: // signed: "base64--hex HMAC-SHA1"
		want, err := hex.DecodeString(parts[1])
		if err != nil || len(want) != sha1.Size {
			return Match{}, false
		}
		for i, d := range keys {
			if hmacSHA1(d.cbcSign, parts[0], want) {
				return Match{Key: RailsKeys[i], Scheme: "Rails encrypted cookie (AES-256-CBC signed with HMAC-SHA1, key from secret_key_base)"}, true
			}
			if hmacSHA1([]byte(RailsKeys[i].Secret), parts[0], want) {
				return Match{Key: RailsKeys[i], Scheme: "Rails 3 signed cookie (HMAC-SHA1 under secret_token)"}, true
			}
		}
	}
	return Match{}, false
}

func hmacSHA1(key []byte, data string, want []byte) bool {
	m := hmac.New(sha1.New, key)
	m.Write([]byte(data))
	return hmac.Equal(m.Sum(nil), want)
}

func gcmOpens(key, iv, data, tag []byte) bool {
	b, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return false
	}
	_, err = g.Open(nil, iv, append(append([]byte{}, data...), tag...), nil)
	return err == nil
}
