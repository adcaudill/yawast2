// Package tokens looks for predictable patterns in a series of tokens a
// server issued: counters, times, hashes of either, and too few bits.
package tokens

import (
	"crypto/md5"  //nolint:gosec // recognizing tokens made with MD5, not using it
	"crypto/sha1" //nolint:gosec // recognizing tokens made with SHA-1, not using it
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Pattern is what a series of a token's values shows about how it is
// made: kind is "" when nothing predictable was found.
type Pattern struct {
	Kind   string // counter, timestamp, hashed counter, hashed timestamp, short, under-128
	Detail string // a sentence for the report
	Bits   float64
	// Preimages are the values hashed, for hashed kinds (sample -> input).
	Preimages map[string]string
}

var (
	decimalToken = regexp.MustCompile(`^[0-9]{1,19}$`)
	hexToken     = regexp.MustCompile(`^(?:[0-9a-f]+|[0-9A-F]+)$`)
)

// maxHashedCounter bounds the counters tried as a hash's input.
const maxHashedCounter = 100000

// Analyze looks for a predictable pattern in values, issued in order
// at the times given: the part that changes from one value to the next is
// a counter, a Unix time, or an MD5, SHA-1, SHA-256, or SHA-512 hash of a
// small counter or of the time; or it is too short to be unguessable
// (under 64 bits), or shorter than ASVS asks (under 128).
func Analyze(values []string, at []time.Time) Pattern {
	if len(values) < 2 {
		return Pattern{}
	}
	distinct := map[string]bool{}
	for _, v := range values {
		distinct[v] = true
	}
	if len(distinct) < 2 {
		return Pattern{} // the same each time: not a token issued per visit
	}
	prefix, suffix := commonAffixes(values)
	middles := make([]string, len(values))
	for i, v := range values {
		middles[i] = v[len(prefix) : len(v)-len(suffix)]
	}
	where := ""
	if prefix != "" || suffix != "" {
		where = " (the part between " + strconv.Quote(prefix) + " and " + strconv.Quote(suffix) + ")"
	}

	if allMatch(middles, decimalToken) {
		nums := make([]int64, len(middles))
		for i, m := range middles {
			nums[i], _ = strconv.ParseInt(m, 10, 64)
		}
		if unit, ok := timestamps(nums, at); ok {
			return Pattern{Kind: "timestamp", Detail: "each value is the time it was issued, in Unix " + unit + where}
		}
		if step, ok := counter(nums); ok {
			return Pattern{Kind: "counter", Detail: "each value is the one before plus " + step + where}
		}
	}
	// Hashes whole (two may share a first character by chance).
	if p, ok := hashed(values, at); ok {
		return p
	}
	bits := KeyspaceBits(middles)
	if bits < 64 {
		return Pattern{Kind: "short", Bits: bits, Detail: "the part that changes" + where + " holds about " +
			strconv.Itoa(int(bits)) + " Bits: few enough to guess"}
	}
	// KeyspaceBits is the most the values can hold: under 128 is under
	// what ASVS asks of session tokens, whatever the generator.
	if bits < 128 {
		return Pattern{Kind: "under-128", Bits: bits, Detail: "the part that changes" + where + " holds at most " +
			strconv.Itoa(int(bits)) + " bits, under the 128 OWASP ASVS asks of session tokens"}
	}
	return Pattern{Bits: bits}
}

// commonAffixes returns the longest prefix and suffix all values share,
// not overlapping in the shortest.
func commonAffixes(values []string) (prefix, suffix string) {
	prefix = values[0]
	for _, v := range values[1:] {
		for !strings.HasPrefix(v, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
	}
	shortest := len(values[0])
	for _, v := range values {
		shortest = min(shortest, len(v))
	}
	suffix = values[0][len(values[0])-min(len(values[0]), shortest-len(prefix)):]
	for _, v := range values[1:] {
		for !strings.HasSuffix(v, suffix) {
			suffix = suffix[1:]
		}
	}
	// A shared leading digit of a counter or time is part of the number.
	for prefix != "" && isDigit(prefix[len(prefix)-1]) {
		prefix = prefix[:len(prefix)-1]
	}
	for suffix != "" && isDigit(suffix[0]) {
		suffix = suffix[1:]
	}
	return prefix, suffix
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func allMatch(values []string, re *regexp.Regexp) bool {
	for _, v := range values {
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

// timestamps reports values that are the times they were issued: within a
// day of the time each was received (a server's clock may be off), in Unix
// seconds, milliseconds, or microseconds, and never going back.
func timestamps(nums []int64, at []time.Time) (string, bool) {
	for _, u := range []struct {
		name string
		of   func(time.Time) int64
		day  int64
	}{
		{"seconds", func(t time.Time) int64 { return t.Unix() }, 86400},
		{"milliseconds", func(t time.Time) int64 { return t.UnixMilli() }, 86400 * 1000},
		{"microseconds", func(t time.Time) int64 { return t.UnixMicro() }, 86400 * 1000 * 1000},
		{"nanoseconds", func(t time.Time) int64 { return t.UnixNano() }, 86400 * 1000 * 1000 * 1000},
	} {
		ok := true
		for i, n := range nums {
			if d := n - u.of(at[i]); d > u.day || d < -u.day || (i > 0 && n < nums[i-1]) {
				ok = false
				break
			}
		}
		if ok {
			return u.name, true
		}
	}
	return "", false
}

// counter reports values that go up by small steps (a few, where other
// visitors took some in between), never back.
func counter(nums []int64) (string, bool) {
	steps := map[int64]int{}
	for i := 1; i < len(nums); i++ {
		d := nums[i] - nums[i-1]
		if d <= 0 || d > 1000 {
			return "", false
		}
		steps[d]++
	}
	if len(steps) == 1 {
		for d := range steps {
			return strconv.FormatInt(d, 10), true
		}
	}
	return "a few", true
}

// hashed reports values that are hashes of a small counter or of the time
// they were issued (in seconds): half of them or more, matched to what was
// hashed.
func hashed(values []string, at []time.Time) (Pattern, bool) {
	if !allMatch(values, hexToken) {
		return Pattern{}, false
	}
	var name string
	var newHash func() hash.Hash
	switch len(values[0]) {
	case 32:
		name, newHash = "MD5", md5.New
	case 40:
		name, newHash = "SHA-1", sha1.New
	case 64:
		name, newHash = "SHA-256", sha256.New
	case 128:
		name, newHash = "SHA-512", sha512.New
	default:
		return Pattern{}, false
	}
	want := map[string]bool{}
	for _, v := range values {
		if len(v) != len(values[0]) {
			return Pattern{}, false
		}
		want[strings.ToLower(v)] = true
	}
	found := map[string]string{}
	h := newHash()
	try := func(input string) {
		h.Reset()
		h.Write([]byte(input))
		if sum := hex.EncodeToString(h.Sum(nil)); want[sum] {
			found[sum] = input
		}
	}
	for i := range maxHashedCounter + 1 {
		try(strconv.Itoa(i))
	}
	counted := len(found)
	lo, hi := at[0].Unix(), at[0].Unix()
	for _, t := range at {
		lo, hi = min(lo, t.Unix()), max(hi, t.Unix())
	}
	for t := lo - 600; t <= hi+600; t++ {
		try(strconv.FormatInt(t, 10))
	}
	if len(found)*2 < len(want) {
		return Pattern{}, false
	}
	kind, of := "hashed counter", "a counter"
	if counted*2 < len(want) {
		kind, of = "hashed timestamp", "the time it was issued"
	}
	pre := map[string]string{}
	for _, v := range values {
		if in, ok := found[strings.ToLower(v)]; ok {
			pre[v] = in
		}
	}
	return Pattern{Kind: kind, Detail: "each value is the " + name + " hash of " + of, Preimages: pre}, true
}

// KeyspaceBits estimates how many bits the values carry: the length of the
// longest times the bits of the smallest alphabet their characters fit
// (digits, hex, lowercase letters and digits, letters and digits, base64).
func KeyspaceBits(values []string) float64 {
	longest := 0
	var all strings.Builder
	for _, v := range values {
		longest = max(longest, len(v))
		all.WriteString(v)
	}
	s := all.String()
	alphabet := 0.0
	switch {
	case strings.Trim(s, "0123456789") == "":
		alphabet = 10
	case hexToken.MatchString(s):
		alphabet = 16
	case strings.Trim(s, "0123456789abcdefghijklmnopqrstuvwxyz") == "":
		alphabet = 36
	case strings.Trim(s, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == "":
		alphabet = 62
	default:
		alphabet = 64
	}
	return float64(longest) * math.Log2(alphabet)
}
