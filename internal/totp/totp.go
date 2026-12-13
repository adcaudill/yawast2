// Package totp generates time-based one-time passwords (RFC 6238), the
// codes authenticator apps show, for signing in to sites with a second
// factor.
package totp

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238's default algorithm, as authenticator apps use it
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Key is a TOTP secret and its parameters.
type Key struct {
	Secret []byte
	Digits int           // 6 or 8
	Period time.Duration // 30s, usually
	Algo   string        // SHA1, SHA256, or SHA512
}

// Parse reads a secret as sites show it when setting up an authenticator:
// base32 (spaces and case ignored, padding optional), or an otpauth://
// URI (its secret, algorithm, digits, and period).
func Parse(s string) (Key, error) {
	k := Key{Digits: 6, Period: 30 * time.Second, Algo: "SHA1"}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return Key{}, fmt.Errorf("the otpauth URI doesn't parse: %w", err)
		}
		if !strings.EqualFold(u.Host, "totp") {
			return Key{}, fmt.Errorf("an otpauth://%s URI is not a TOTP secret", u.Host)
		}
		q := u.Query()
		s = q.Get("secret")
		if a := strings.ToUpper(q.Get("algorithm")); a != "" {
			k.Algo = a
		}
		if d := q.Get("digits"); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil {
				return Key{}, fmt.Errorf("digits %q is not a number", d)
			}
			k.Digits = n
		}
		if p := q.Get("period"); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 {
				return Key{}, fmt.Errorf("period %q is not a number of seconds", p)
			}
			k.Period = time.Duration(n) * time.Second
		}
	}
	if len(s) >= 6 && len(s) <= 8 && strings.Trim(s, "0123456789") == "" {
		return Key{}, errors.New("that's a one-time code, not the secret that makes them (in 1Password, op://vault/item/one-time password without ?attribute=otp)")
	}
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	switch {
	case clean == "":
		return Key{}, errors.New("the secret is empty")
	case err != nil:
		return Key{}, errors.New("the secret is not base32 (as sites show it: letters A-Z and digits 2-7)")
	case len(secret) < 10:
		return Key{}, errors.New("the secret is too short (sites use at least 80 bits)")
	case k.Digits != 6 && k.Digits != 8:
		return Key{}, fmt.Errorf("digits is 6 or 8, not %d", k.Digits)
	case k.Algo != "SHA1" && k.Algo != "SHA256" && k.Algo != "SHA512":
		return Key{}, fmt.Errorf("algorithm is SHA1, SHA256, or SHA512, not %s", k.Algo)
	}
	k.Secret = secret
	return k, nil
}

// Step returns the time step t falls in.
func (k Key) Step(t time.Time) int64 { return t.Unix() / int64(k.Period/time.Second) }

// StepEnds returns when step ends.
func (k Key) StepEnds(step int64) time.Time {
	return time.Unix((step+1)*int64(k.Period/time.Second), 0)
}

// Code returns the code for a time step.
func (k Key) Code(step int64) string {
	var h func() hash.Hash
	switch k.Algo {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		h = sha1.New
	}
	mac := hmac.New(h, k.Secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // a time step, never negative
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range k.Digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", k.Digits, bin%mod)
}
