package inject

import (
	"crypto/rand"
	"math/big"
)

const (
	lowerAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	lower      = "abcdefghijklmnopqrstuvwxyz"
)

// Token returns a random lowercase alphanumeric string of length n, starting
// with "yw" so markers are easy to spot in evidence.
func Token(n int) string {
	if n < 3 {
		n = 3
	}
	b := []byte("yw")
	for len(b) < n {
		i, _ := rand.Int(rand.Reader, big.NewInt(int64(len(lowerAlnum))))
		b = append(b, lowerAlnum[i.Int64()])
	}
	return string(b)
}

// Letters returns n random lowercase letters (valid as an HTML tag name).
func Letters(n int) string {
	b := make([]byte, n)
	for i := range b {
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(len(lower))))
		b[i] = lower[j.Int64()]
	}
	return string(b)
}

// Number returns a random integer in [lo, hi).
func Number(lo, hi int) int {
	j, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
	return lo + int(j.Int64())
}

// ConditionNumbers returns two different numbers for a true (a = a) and a
// false (a = b) condition, that nothing else reads as a value of its own:
// five digits ending in 60 to 99, so no date parser takes them for a time
// of day (PHP read 2316 after a date as 23:16) or a year.
func ConditionNumbers() (a, b int) {
	a = Number(100, 990)*100 + Number(60, 100)
	return a, a + Number(1, 9)*100
}
