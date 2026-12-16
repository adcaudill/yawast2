package tlsprobe

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// The published primes' first words, from the RFCs; all end in 64 one bits.
func TestKnownPrimes(t *testing.T) {
	t.Parallel()
	prefixes := map[string]string{
		"RFC 2409 Oakley group 2": "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
		"RFC 3526 group 14":       "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
		"RFC 7919 ffdhe2048":      "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1",
		"RFC 7919 ffdhe4096":      "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1",
	}
	primes := KnownPrimes()
	if len(primes) != len(knownGroups)+len(listedPrimes) {
		t.Fatalf("%d primes", len(primes))
	}
	for i, p := range primes {
		hex := fmt.Sprintf("%X", p.P)
		if p.P.BitLen() != p.Bits || i < len(knownGroups) && !strings.HasSuffix(hex, "FFFFFFFFFFFFFFFF") {
			t.Errorf("%s: %d bits, ends %s", p.Name, p.P.BitLen(), hex[len(hex)-16:])
		}
		for name, prefix := range prefixes {
			if strings.HasPrefix(p.Name, name+" ") && !strings.HasPrefix(hex, prefix) {
				t.Errorf("%s: starts %s, want %s", p.Name, hex[:48], prefix)
			}
		}
		// Safe primes: p and (p-1)/2 prime. Checked for the smaller groups
		// (the larger ones take seconds).
		if p.Bits <= 2048 {
			q := new(big.Int).Rsh(p.P, 1)
			if !p.P.ProbablyPrime(8) || !q.ProbablyPrime(8) {
				t.Errorf("%s is not a safe prime", p.Name)
			}
		}
	}
	if _, ok := LookupPrime(primes[1].P); !ok {
		t.Error("lookup")
	}
	if k, ok := LookupPrime(primes[len(knownGroups)].P); !ok || k.Bits != 1024 {
		t.Errorf("nginx's prime: %+v", k)
	}
	if _, ok := LookupPrime(big.NewInt(23)); ok {
		t.Error("lookup of an unknown prime")
	}
}
