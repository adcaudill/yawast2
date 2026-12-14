package auth

import (
	"crypto/md5" //nolint:gosec // making test tokens as DVWA does
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // making test tokens
	"encoding/base32"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeTokens(t *testing.T) {
	t.Parallel()
	now := time.Now()
	times := func(n int, step time.Duration) []time.Time {
		out := make([]time.Time, n)
		for i := range out {
			out[i] = now.Add(time.Duration(i) * step)
		}
		return out
	}
	series := func(n int, f func(i int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	random := func(bytes int) func(int) string {
		return func(int) string {
			b := make([]byte, bytes)
			_, _ = rand.Read(b)
			return hex.EncodeToString(b)
		}
	}
	at := times(20, 300*time.Millisecond)
	for _, tt := range []struct {
		name   string
		values []string
		want   string
	}{
		// DVWA's weak session IDs, low to impossible.
		{"counter", series(20, func(i int) string { return strconv.Itoa(i + 1) }), "counter"},
		{"time()", series(20, func(i int) string { return strconv.FormatInt(at[i].Unix(), 10) }), "timestamp"},
		{"md5(counter)", series(20, func(i int) string { s := md5.Sum([]byte(strconv.Itoa(i + 1))); return hex.EncodeToString(s[:]) }), "hashed counter"}, //nolint:gosec // test tokens made as weak sites make them
		{"random_bytes(20)", series(20, random(20)), ""},
		// Others.
		{"a counter with a prefix", series(20, func(i int) string { return "sess-" + strconv.Itoa(1000+i*3) }), "counter"},
		{"milliseconds", series(20, func(i int) string { return strconv.FormatInt(at[i].UnixMilli(), 10) }), "timestamp"},
		{"nanoseconds", series(20, func(i int) string { return strconv.FormatInt(at[i].UnixNano(), 10) }), "timestamp"},
		{"sha1(time)", series(20, func(i int) string {
			s := sha1.Sum([]byte(strconv.FormatInt(at[i].Unix(), 10))) //nolint:gosec // test tokens made as weak sites make them
			return hex.EncodeToString(s[:])
		}), "hashed timestamp"},
		{"six random hex", series(20, random(3)), "short"},
		{"a random UUID-length hex", series(20, random(16)), ""},
		// 64 to 127 bits: unguessable, but under what ASVS asks.
		{"twelve random bytes", series(20, random(12)), "under-128"},
		{"ASP.NET session ID", series(20, func(int) string {
			b := make([]byte, 15)
			_, _ = rand.Read(b)
			return strings.ToLower(base32.StdEncoding.EncodeToString(b))[:24]
		}), "under-128"},
		{"the same each time", series(20, func(int) string { return "low" }), ""},
		// A large random number isn't a counter.
		{"random numbers", series(20, func(i int) string { return strconv.Itoa(98765432 * (i*7919%13 + 1)) }), "short"},
	} {
		if got := analyzeTokens(tt.values, at); got.kind != tt.want {
			t.Errorf("%s: %q (%s), want %q", tt.name, got.kind, got.detail, tt.want)
		}
	}
}
