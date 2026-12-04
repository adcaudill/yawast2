package asn

import (
	"bytes"
	"net/netip"
	"testing"
)

const sample = `1.0.0.0	1.0.0.255	13335	US	CLOUDFLARENET - Cloudflare, Inc.
1.0.1.0	1.0.3.255	0	None	Not routed
1.0.4.0	1.0.5.255	38803	AU	GTELECOM-AS-AP - Gtelecom Pty Ltd
1.0.6.0	1.0.7.255	38803	AU	GTELECOM-AS-AP - Gtelecom Pty Ltd
2001:db8::	2001:db8:0:ffff:ffff:ffff:ffff:ffff	64500	ZZ	EXAMPLE-V6
2001:db8:1::	2001:db8:1::ff	64501	ZZ	TINY-V6
2001:db8:1::100	2001:db8:1:0:ffff:ffff:ffff:ffff	64500	ZZ	EXAMPLE-V6
`

func TestBuildAndLookup(t *testing.T) {
	compact, err := Build(bytes.NewReader([]byte(sample)))
	if err != nil {
		t.Fatal(err)
	}
	db, err := Decode(compact, "test")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]uint32{
		"1.0.0.1":          13335,
		"1.0.2.1":          0, // unrouted: no answer
		"1.0.5.255":        38803,
		"1.0.7.1":          38803, // merged with the adjacent range
		"1.1.1.1":          0,
		"2001:db8::1":      64500,
		"2001:db8:1::42":   64501, // smaller than a /64: kept exactly
		"2001:db8:1::1:0":  64500, // the rest of that /64
		"::ffff:1.0.0.1":   13335, // IPv4-mapped
		"2001:db8:ffff::1": 0,
	} {
		got, ok := db.Lookup(netip.MustParseAddr(addr))
		if (want == 0) != !ok || got.ASN != want {
			t.Errorf("%s: got AS%d (%v), want AS%d", addr, got.ASN, ok, want)
		}
	}
	if info, _ := db.Lookup(netip.MustParseAddr("1.0.0.1")); info.String() != "AS13335 CLOUDFLARENET - Cloudflare, Inc. (US)" {
		t.Errorf("info = %q", info)
	}
	// Deterministic output: rebuilding the same input gives the same bytes.
	again, _ := Build(bytes.NewReader([]byte(sample)))
	if !bytes.Equal(compact, again) {
		t.Error("Build is not deterministic")
	}
}

func TestDecodeRejectsBadData(t *testing.T) {
	compact, _ := Build(bytes.NewReader([]byte(sample)))
	for name, b := range map[string][]byte{"empty": nil, "not gzip": []byte("1.0.0.0\t1.0.0.255"), "truncated": compact[:len(compact)/2]} {
		if _, err := Decode(b, "x"); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := Build(bytes.NewReader([]byte("garbage\n"))); err == nil {
		t.Error("built from garbage")
	}
}

func TestEmbedded(t *testing.T) {
	db, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	// Long-stable assignments.
	for addr, want := range map[string]uint32{"8.8.8.8": 15169, "1.1.1.1": 13335, "2001:4860:4860::8888": 15169} {
		if got, ok := db.Lookup(netip.MustParseAddr(addr)); !ok || got.ASN != want {
			t.Errorf("%s: AS%d, want AS%d", addr, got.ASN, want)
		}
	}
	if _, ok := db.Lookup(netip.MustParseAddr("10.1.2.3")); ok {
		t.Error("private address has an AS")
	}
}
