// Package flasksession verifies Flask session cookies (itsdangerous's
// URLSafeTimedSerializer, as Flask's SecureCookieSessionInterface uses it)
// against candidate secret keys, and reads their contents.
package flasksession

import (
	"bytes"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // Flask signs sessions with HMAC-SHA1
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
)

// salt is the salt Flask's session interface gives itsdangerous.
const salt = "cookie-session"

// Cookie is a Flask session cookie's parts: the payload (base64url, with a
// leading "." when zlib-compressed), the timestamp, and the signature.
type Cookie struct {
	Value              string
	payload, timestamp string
	signature          []byte
}

// Parse reads a cookie value as a Flask session, or reports it isn't one.
func Parse(v string) (Cookie, bool) {
	sep := strings.LastIndexByte(v, '.')
	if sep <= 0 {
		return Cookie{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(v[sep+1:])
	if err != nil || len(sig) != sha1.Size {
		return Cookie{}, false
	}
	rest := v[:sep]
	tsep := strings.LastIndexByte(rest, '.')
	if tsep <= 0 {
		return Cookie{}, false
	}
	c := Cookie{Value: v, payload: rest[:tsep], timestamp: rest[tsep+1:], signature: sig}
	if c.Data() == nil {
		return Cookie{}, false
	}
	return c, true
}

// Data is the session's JSON, or nil when it isn't JSON.
func (c Cookie) Data() []byte {
	p, compressed := strings.CutPrefix(c.payload, ".")
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return nil
	}
	if compressed {
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		if raw, err = io.ReadAll(io.LimitReader(r, 1<<20)); err != nil {
			return nil
		}
	}
	if !json.Valid(raw) {
		return nil
	}
	return raw
}

// Signed reports whether key signed the cookie.
func (c Cookie) Signed(key string) bool {
	// itsdangerous's default key derivation ("django-concat" is older):
	// HMAC-SHA1 of the salt under the secret key.
	d := hmac.New(sha1.New, []byte(key))
	d.Write([]byte(salt))
	m := hmac.New(sha1.New, d.Sum(nil))
	m.Write([]byte(c.payload + "." + c.timestamp))
	return hmac.Equal(m.Sum(nil), c.signature)
}

// Key returns the first of keys that signed the cookie.
func (c Cookie) Key(keys []string) (string, bool) {
	for _, k := range keys {
		if c.Signed(k) {
			return k, true
		}
	}
	return "", false
}

// Key is a secret key known to be used, and where it comes from.
type Key struct {
	Secret, Source string
	// Superset marks Apache Superset's defaults and documented examples
	// (CVE-2023-27524).
	Superset bool
}

// Known are secret keys shipped as defaults or printed in documentation and
// tutorials, which deployments keep.
var Known = []Key{
	// Apache Superset (Horizon3.ai's list for CVE-2023-27524).
	{"\x02\x01thisismyscretkey\x01\x02\\e\\y\\y\\h", "Apache Superset's default before 1.4.1", true},
	{"CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET", "Apache Superset's default from 1.4.1 (2.1.0 refuses to start with it, unless told to)", true},
	{"thisISaSECRET_1234", "Apache Superset's Docker documentation", true},
	{"YOUR_OWN_RANDOM_GENERATED_SECRET_KEY", "Apache Superset's configuration documentation", true},
	{"TEST_NON_DEV_SECRET", "Apache Superset's docker-compose files", true},
	// Flask's documentation and tutorials, and the usual placeholders.
	{"dev", "the Flask tutorial (flaskr)", false},
	{"development key", "the Flask tutorial (before 1.0)", false},
	{"you-will-never-guess", "the Flask Mega-Tutorial", false},
	{"hard to guess string", "Flask Web Development (the book)", false},
	{"super secret key", "Flask examples", false},
	{"secret", "a common placeholder", false},
	{"secret_key", "a common placeholder", false},
	{"secret-key", "a common placeholder", false},
	{"secretkey", "a common placeholder", false},
	{"SECRET_KEY", "a common placeholder", false},
	{"changeme", "a common placeholder", false},
	{"change_me", "a common placeholder", false},
	{"change-me", "a common placeholder", false},
	{"supersecretkey", "a common placeholder", false},
	{"mysecretkey", "a common placeholder", false},
	{"my_secret_key", "a common placeholder", false},
	{"your-secret-key", "a common placeholder", false},
	{"your_secret_key", "a common placeholder", false},
	{"your_secret_key_here", "a common placeholder", false},
	{"development", "a common placeholder", false},
	{"flask", "a common placeholder", false},
	{"password", "a common placeholder", false},
	{"key", "a common placeholder", false},
}

// Known returns the known key that signed the cookie.
func (c Cookie) Known() (Key, bool) {
	for _, k := range Known {
		if c.Signed(k.Secret) {
			return k, true
		}
	}
	return Key{}, false
}
