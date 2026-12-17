package knownkeys

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// SymfonyKeys are APP_SECRET (kernel.secret) values Symfony projects ship.
var SymfonyKeys = []Key{
	{"ThisTokenIsNotSoSecretChangeIt", "Symfony Standard Edition's parameters.yml.dist (2.x to 3.4), and Akeneo PIM's .env"},
	{"EDITME", "Sylius's .env"},
	{"!ChangeMe!", "API Platform's demo .env"},
	{"67d829bf61dc5f87a73fd814e2c9f629", "the Symfony Demo application's .env (1.5)"},
	{"2ca64f8d83b9e89f5f19d672841d6bb8", "the Symfony Demo application's .env (1.6 and later)"},
}

// phpURLEncode is PHP's urlencode (and http_build_query's encoding):
// letters, digits, "-", "_", and "." as they are, a space as "+",
// everything else %XX.
func phpURLEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SymfonyFragment is a URL for Symfony's fragment handler at base
// (scheme://host[:port], as the server sees itself: the port only when
// it isn't the scheme's default) rendering attributes (http_build_query'd
// into _path), signed with secret as Symfony's UriSigner signs (3.4
// onward): base64 HMAC-SHA256 of the URL, its query rebuilt with keys
// sorted, under the secret.
func SymfonyFragment(base, path, attributes, secret string) string {
	u := base + path + "?_path=" + phpURLEncode(attributes)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(u))
	return u + "&_hash=" + phpURLEncode(base64.StdEncoding.EncodeToString(m.Sum(nil)))
}
