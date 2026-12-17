package knownkeys

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
)

// LaravelKeys are APP_KEY values Laravel projects ship in their example
// configuration, which installs keep.
var LaravelKeys = []Key{
	{"SomeRandomString", "Laravel's .env.example (5.0 to 5.2), and BookStack's"},
	{"SomeRandomStringOf32CharsExactly", "Firefly III's .env.example"},
	{"base64:RR++yx2rJ9kdxbdh3+AmbHLDQu+Q76i++co9Y8ybbno=", "Invoice Ninja's .env.example"},
	{"base64:UNQNf1SXeASNkWux01Rj8EnHYx8FO0kAxWNDwktclkk=", "solidtime's .env.example"},
	{"base64:kgk/4DW1vEVy7aEvet5FPp5un6PIGe/so8H0mvoUtW0=", "Crater's .env.example"},
}

// laravelPayload is Laravel's encrypted value: base64 JSON.
type laravelPayload struct {
	IV    string `json:"iv"`
	Value string `json:"value"`
	MAC   string `json:"mac"`
}

// LaravelEncrypted parses a Laravel encrypted value (its cookies: the
// session, XSRF-TOKEN, any encrypted cookie), URL-encoded or not.
func LaravelEncrypted(v string) (laravelPayload, bool) {
	if u, err := url.PathUnescape(v); err == nil {
		v = u
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return laravelPayload{}, false
	}
	var p laravelPayload
	if json.Unmarshal(raw, &p) != nil || p.IV == "" || p.Value == "" || len(p.MAC) != 64 {
		return laravelPayload{}, false
	}
	return p, true
}

// laravelKeyBytes is an APP_KEY's key: base64-decoded after "base64:", or
// the string's bytes.
func laravelKeyBytes(k string) []byte {
	if b64, ok := strings.CutPrefix(k, "base64:"); ok {
		if b, err := base64.StdEncoding.DecodeString(b64); err == nil {
			return b
		}
	}
	return []byte(k)
}

// LaravelKey verifies a Laravel encrypted value's MAC (HMAC-SHA256 of the
// IV and the ciphertext, as base64, under APP_KEY) against the known
// keys. AES-GCM values (cipher aes-*-gcm) carry no MAC and aren't checked.
func LaravelKey(v string) (Match, bool) {
	p, ok := LaravelEncrypted(v)
	if !ok {
		return Match{}, false
	}
	want, err := hex.DecodeString(p.MAC)
	if err != nil {
		return Match{}, false
	}
	for _, k := range LaravelKeys {
		m := hmac.New(sha256.New, laravelKeyBytes(k.Secret))
		m.Write([]byte(p.IV + p.Value))
		if hmac.Equal(m.Sum(nil), want) {
			return Match{Key: k, Scheme: "Laravel encrypted cookie (MAC: HMAC-SHA256 under APP_KEY)"}, true
		}
	}
	return Match{}, false
}
