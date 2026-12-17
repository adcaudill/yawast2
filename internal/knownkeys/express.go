package knownkeys

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // keygrip signs with HMAC-SHA1
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
)

// ExpressKeys are Express signing secrets from its documentation and
// examples.
var ExpressKeys = []Key{
	{"keyboard cat", "the express-session documentation and Express's session examples"},
	{"shhhh, very secret", "Express's auth example"},
	{"manny is cool", "Express's cookie-sessions example"},
	{"my secret here", "Express's cookies example (cookie-parser)"},
	{"some secret here", "Express's MVC example"},
	{"key1", "the cookie-session documentation"},
	{"key2", "the cookie-session documentation"},
	{"secret", "a common placeholder"},
	{"your secret", "a common placeholder"},
	{"your-secret-key", "a common placeholder"},
	{"changeme", "a common placeholder"},
	{"mysecret", "a common placeholder"},
}

// ExpressSigned verifies a cookie-signature value ("s:" + value + "." +
// base64 HMAC-SHA256, as express-session and cookie-parser's signed
// cookies are), URL-encoded or not.
func ExpressSigned(v string) (Match, bool) {
	if u, err := url.PathUnescape(v); err == nil { // "+" is base64, not a space
		v = u
	}
	rest, ok := strings.CutPrefix(v, "s:")
	if !ok {
		return Match{}, false
	}
	dot := strings.LastIndexByte(rest, '.')
	if dot <= 0 {
		return Match{}, false
	}
	value, sig := rest[:dot], rest[dot+1:]
	want, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimRight(sig, "="))
	if err != nil || len(want) != sha256.Size {
		return Match{}, false
	}
	for _, k := range ExpressKeys {
		m := hmac.New(sha256.New, []byte(k.Secret))
		m.Write([]byte(value))
		if hmac.Equal(m.Sum(nil), want) {
			return Match{Key: k, Scheme: "Express signed cookie (cookie-signature, HMAC-SHA256)"}, true
		}
	}
	return Match{}, false
}

// ExpressKeygrip verifies cookie-session's signature cookie (name.sig):
// keygrip's base64url HMAC-SHA1 of "name=value".
func ExpressKeygrip(name, value, sig string) (Match, bool) {
	want, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(sig, "="))
	if err != nil || len(want) != sha1.Size {
		return Match{}, false
	}
	for _, k := range ExpressKeys {
		m := hmac.New(sha1.New, []byte(k.Secret))
		m.Write([]byte(name + "=" + value))
		if hmac.Equal(m.Sum(nil), want) {
			return Match{Key: k, Scheme: "cookie-session signature (keygrip, HMAC-SHA1)"}, true
		}
	}
	return Match{}, false
}
