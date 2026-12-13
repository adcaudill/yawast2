package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B's test vectors.
func TestRFC6238(t *testing.T) {
	seeds := map[string]string{
		"SHA1":   "12345678901234567890",
		"SHA256": "12345678901234567890123456789012",
		"SHA512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	for _, tt := range []struct {
		unix int64
		algo string
		want string
	}{
		{59, "SHA1", "94287082"}, {59, "SHA256", "46119246"}, {59, "SHA512", "90693936"},
		{1111111109, "SHA1", "07081804"}, {1111111109, "SHA256", "68084774"}, {1111111109, "SHA512", "25091201"},
		{1234567890, "SHA1", "89005924"}, {1234567890, "SHA256", "91819424"}, {1234567890, "SHA512", "93441116"},
		{20000000000, "SHA1", "65353130"}, {20000000000, "SHA256", "77737706"}, {20000000000, "SHA512", "47863826"},
	} {
		k := Key{Secret: []byte(seeds[tt.algo]), Digits: 8, Period: 30 * time.Second, Algo: tt.algo}
		if got := k.Code(k.Step(time.Unix(tt.unix, 0))); got != tt.want {
			t.Errorf("%s at %d: %s, want %s", tt.algo, tt.unix, got, tt.want)
		}
	}
}

func TestParse(t *testing.T) {
	b32 := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	spaced := strings.ToLower(b32[:4] + " " + b32[4:8] + " " + strings.TrimRight(b32[8:], "="))
	for _, s := range []string{b32, spaced, "otpauth://totp/Lab:alice?secret=" + strings.TrimRight(b32, "=") + "&issuer=Lab"} {
		k, err := Parse(s)
		if err != nil || string(k.Secret) != "12345678901234567890" || k.Digits != 6 || k.Period != 30*time.Second || k.Algo != "SHA1" {
			t.Errorf("%q: %+v %v", s, k, err)
		}
	}
	k, err := Parse("otpauth://totp/x?secret=" + b32 + "&algorithm=sha256&digits=8&period=60")
	if err != nil || k.Algo != "SHA256" || k.Digits != 8 || k.Period != time.Minute {
		t.Fatalf("%+v %v", k, err)
	}
	if k.StepEnds(k.Step(time.Unix(61, 0))) != time.Unix(120, 0) {
		t.Error("step end")
	}
	for s, want := range map[string]string{
		"":                               "empty",
		"not base32!":                    "not base32",
		"MFRGG":                          "too short",
		"otpauth://hotp/x?secret=" + b32: "not a TOTP",
		"otpauth://totp/x?secret=" + b32 + "&digits=7":      "6 or 8",
		"otpauth://totp/x?secret=" + b32 + "&algorithm=MD5": "SHA1, SHA256",
	} {
		if _, err := Parse(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", s, err)
		}
	}
}
