package tlsprobe

import (
	"math/big"
	"sync"
)

// KnownPrime is a published Diffie-Hellman group.
type KnownPrime struct {
	Name string // e.g. "RFC 2409 Oakley group 2 (1024-bit MODP)"
	Bits int
	P    *big.Int
}

// The MODP groups of RFC 2409 and RFC 3526, and the FFDHE groups of
// RFC 7919, are defined by formula rather than listed:
//
//	MODP:  p = 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + k)
//	FFDHE: p = 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * e) + k)
//
// so they are computed here, which avoids transcribing thousands of hex
// digits. Tests check the results against the RFCs' first and last words
// and that each p is a safe prime.
var knownGroups = []struct {
	name  string
	bits  int
	k     int64
	useE  bool
	group string
}{
	{"RFC 2409 Oakley group 1", 768, 149686, false, "MODP"},
	{"RFC 2409 Oakley group 2", 1024, 129093, false, "MODP"},
	{"RFC 3526 group 5", 1536, 741804, false, "MODP"},
	{"RFC 3526 group 14", 2048, 124476, false, "MODP"},
	{"RFC 3526 group 15", 3072, 1690314, false, "MODP"},
	{"RFC 3526 group 16", 4096, 240904, false, "MODP"},
	{"RFC 3526 group 17", 6144, 929484, false, "MODP"},
	{"RFC 3526 group 18", 8192, 4743158, false, "MODP"},
	{"RFC 7919 ffdhe2048", 2048, 560316, true, "FFDHE"},
	{"RFC 7919 ffdhe3072", 3072, 2625351, true, "FFDHE"},
	{"RFC 7919 ffdhe4096", 4096, 5736041, true, "FFDHE"},
	{"RFC 7919 ffdhe6144", 6144, 15705020, true, "FFDHE"},
	{"RFC 7919 ffdhe8192", 8192, 10965728, true, "FFDHE"},
}

// listedPrimes are widely shared primes that aren't defined by formula:
// servers' built-in defaults, used by every install that doesn't set its
// own parameters, which makes precomputation against them (Logjam) pay.
var listedPrimes = []struct {
	name string
	hex  string
}{
	// nginx before 1.11.0 used this when ssl_dhparam wasn't set
	// (src/event/ngx_event_openssl.c, dh1024_p).
	{"nginx default (1024-bit MODP)", "BBBC2DCAD84674907C43FCF580E9CFDBD958A3F568B42D4B08EED4EB0FB3504C6C030276E710800C5CCBBAA8922614C5BEECA565A5FDF1D287A2BC049BE6778060E91A92A757E3048F68B076F7D36CC8F29BA5DF81DC2CA725ECE66270CC9A5035D8CECEEF9EA0274A63AB1E58FAFD4988D0F65D146757DA071DF045CFE16B9B"},
}

var (
	primesOnce sync.Once
	primes     []KnownPrime
)

// KnownPrimes returns the published groups (computed once).
func KnownPrimes() []KnownPrime {
	primesOnce.Do(func() {
		const precision = 8192 // bits of pi and e: enough for 2^(8192-130)
		pi, e := fixedPi(precision), fixedE(precision)
		for _, g := range knownGroups {
			c := pi
			if g.useE {
				c = e
			}
			// floor(2^(n-130) * c), where c is scaled by 2^precision.
			frac := new(big.Int).Rsh(c, uint(precision-(g.bits-130)))
			p := new(big.Int).Lsh(big.NewInt(1), uint(g.bits))
			p.Sub(p, new(big.Int).Lsh(big.NewInt(1), uint(g.bits-64)))
			p.Sub(p, big.NewInt(1))
			mid := new(big.Int).Add(frac, big.NewInt(g.k))
			p.Add(p, mid.Lsh(mid, 64))
			primes = append(primes, KnownPrime{Name: g.name + " (" + itoa(g.bits) + "-bit " + g.group + ")", Bits: g.bits, P: p})
		}
		for _, l := range listedPrimes {
			p, _ := new(big.Int).SetString(l.hex, 16)
			primes = append(primes, KnownPrime{Name: l.name, Bits: p.BitLen(), P: p})
		}
	})
	return primes
}

// LookupPrime returns the published group with prime p, if any.
func LookupPrime(p *big.Int) (KnownPrime, bool) {
	for _, k := range KnownPrimes() {
		if k.P.Cmp(p) == 0 {
			return k, true
		}
	}
	return KnownPrime{}, false
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

// fixedPi returns floor(pi * 2^bits), by Machin's formula
// pi = 16 atan(1/5) - 4 atan(1/239), with guard bits.
func fixedPi(bits uint) *big.Int {
	const guard = 64
	one := new(big.Int).Lsh(big.NewInt(1), bits+guard)
	atanInv := func(x int64) *big.Int {
		// atan(1/x) = sum (-1)^k / ((2k+1) x^(2k+1))
		sum := new(big.Int)
		xx := big.NewInt(x * x)
		term := new(big.Int).Quo(one, big.NewInt(x))
		for k := int64(0); term.Sign() != 0; k++ {
			t := new(big.Int).Quo(term, big.NewInt(2*k+1))
			if k%2 == 0 {
				sum.Add(sum, t)
			} else {
				sum.Sub(sum, t)
			}
			term.Quo(term, xx)
		}
		return sum
	}
	pi := new(big.Int).Mul(atanInv(5), big.NewInt(16))
	pi.Sub(pi, new(big.Int).Mul(atanInv(239), big.NewInt(4)))
	return pi.Rsh(pi, guard)
}

// fixedE returns floor(e * 2^bits), from e = sum 1/n!, with guard bits.
func fixedE(bits uint) *big.Int {
	const guard = 64
	sum := new(big.Int)
	term := new(big.Int).Lsh(big.NewInt(1), bits+guard)
	for n := int64(1); term.Sign() != 0; n++ {
		sum.Add(sum, term)
		term.Quo(term, big.NewInt(n))
	}
	return sum.Rsh(sum, guard)
}
