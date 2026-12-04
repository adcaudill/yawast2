// Package asn maps IP addresses to the autonomous system (network owner)
// that announces them, using iptoasn.com's data (public domain, PDDL v1.0).
//
// The upstream file (ip2asn-combined.tsv.gz, ~11 MB) lists every range,
// including unrouted ones, with the owner's name on every row. The embedded
// copy is rewritten for lookups only (about 3 MB): unrouted ranges are
// dropped, adjacent ranges of the same AS are merged, IPv6 is kept at /64
// granularity, with the few ranges smaller than a /64 kept exactly, names
// are stored once per AS, and ranges are delta-encoded. scripts/update-asn.sh rebuilds it; the
// output is deterministic, so unchanged data produces identical bytes.
package asn

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/datafile"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed asn.bin.gz
var embedded []byte

// SourceURL is iptoasn.com's combined IPv4 and IPv6 file.
const SourceURL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"

const magic = "YASN1"

// Info describes the AS announcing an address.
type Info struct {
	ASN     uint32
	Country string // ISO code, or "None"
	Name    string // e.g. "CLOUDFLARENET - Cloudflare, Inc."
}

func (i Info) String() string {
	return fmt.Sprintf("AS%d %s (%s)", i.ASN, i.Name, i.Country)
}

type span struct {
	start, end uint64 // IPv4 address, or the top 64 bits of an IPv6 address
	as         uint32 // index into DB.ases
}

// exact is an IPv6 range smaller than a /64, kept at full precision.
type exact struct {
	start, end netip.Addr
	as         uint32
}

// DB is a lookup table. It is immutable and safe for concurrent use.
type DB struct {
	ases   []Info
	v4, v6 []span
	small  []exact // sorted by start; checked before v6
	Source finding.DataSource
}

// Lookup returns the AS announcing addr, if any.
func (db *DB) Lookup(addr netip.Addr) (Info, bool) {
	addr = addr.Unmap()
	var key uint64
	spans := db.v4
	if addr.Is4() {
		b := addr.As4()
		key = uint64(binary.BigEndian.Uint32(b[:]))
	} else {
		i := sort.Search(len(db.small), func(i int) bool { return db.small[i].end.Compare(addr) >= 0 })
		if i < len(db.small) && db.small[i].start.Compare(addr) <= 0 {
			return db.ases[db.small[i].as], true
		}
		b := addr.As16()
		key = binary.BigEndian.Uint64(b[:8])
		spans = db.v6
	}
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end >= key })
	if i < len(spans) && spans[i].start <= key {
		return db.ases[spans[i].as], true
	}
	return Info{}, false
}

var (
	embeddedOnce sync.Once
	embeddedDB   *DB
	embeddedErr  error
)

// Embedded returns the table compiled into the binary (decoded once).
func Embedded() (*DB, error) {
	embeddedOnce.Do(func() { embeddedDB, embeddedErr = Decode(embedded, "embedded") })
	return embeddedDB, embeddedErr
}

// Load reads a table from "embedded" (or ""), a file path, or an http(s)
// URL, in either the compact format or iptoasn's ip2asn-combined.tsv(.gz).
func Load(ctx context.Context, spec string) (*DB, error) {
	if spec == "" || spec == "embedded" {
		return Embedded()
	}
	data, err := datafile.Read(ctx, spec, 64<<20)
	if err != nil {
		return nil, fmt.Errorf("asn data: %w", err)
	}
	if db, err := Decode(data, spec); err == nil {
		return db, nil
	}
	compact, err := Build(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("asn data: %w", err)
	}
	return Decode(compact, spec)
}

// Build converts iptoasn's ip2asn-combined.tsv (optionally gzipped: start,
// end, AS number, country, name per line) to the compact gzipped format.
func Build(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		br = bufio.NewReader(zr)
	}
	names := map[uint32]Info{}
	var v4, v6 []span
	var small []exact
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		if len(p) < 5 {
			continue
		}
		n, err := strconv.ParseUint(p[2], 10, 32)
		if err != nil || n == 0 {
			continue // unrouted
		}
		start, err1 := netip.ParseAddr(p[0])
		end, err2 := netip.ParseAddr(p[1])
		if err1 != nil || err2 != nil || start.Is4() != end.Is4() {
			continue
		}
		as := uint32(n)
		names[as] = Info{ASN: as, Country: p[3], Name: p[4]}
		if start.Is4() {
			a, b := start.As4(), end.As4()
			v4 = append(v4, span{uint64(binary.BigEndian.Uint32(a[:])), uint64(binary.BigEndian.Uint32(b[:])), as})
		} else {
			a, b := start.As16(), end.As16()
			if binary.BigEndian.Uint64(a[8:]) != 0 || binary.BigEndian.Uint64(b[8:]) != ^uint64(0) {
				small = append(small, exact{start, end, as}) // not whole /64s
				continue
			}
			v6 = append(v6, span{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(b[:8]), as})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(v4) == 0 {
		return nil, errors.New("no routed IPv4 ranges: not an ip2asn file")
	}

	ases := make([]uint32, 0, len(names))
	for a := range names {
		ases = append(ases, a)
	}
	sort.Slice(ases, func(i, j int) bool { return ases[i] < ases[j] })
	index := make(map[uint32]uint32, len(ases))
	for i, a := range ases {
		index[a] = uint32(i)
	}

	var out bytes.Buffer
	put := func(v uint64) { out.Write(binary.AppendUvarint(nil, v)) }
	str := func(s string) { put(uint64(len(s))); out.WriteString(s) }
	out.WriteString(magic)
	put(uint64(len(ases)))
	var prev uint32
	for _, a := range ases {
		put(uint64(a - prev))
		prev = a
		str(names[a].Country)
		str(names[a].Name)
	}
	sort.Slice(small, func(i, j int) bool { return small[i].start.Less(small[j].start) })
	put(uint64(len(small)))
	for _, e := range small {
		a, b := e.start.As16(), e.end.As16()
		out.Write(a[:])
		out.Write(b[:])
		put(uint64(index[e.as]))
	}
	for _, spans := range [][]span{v4, v6} {
		spans = merge(spans, index)
		put(uint64(len(spans)))
		var last uint64
		for _, s := range spans {
			put(s.start - last)
			put(s.end - s.start)
			put(uint64(s.as))
			last = s.end
		}
	}

	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression) // no name or time: deterministic
	if _, err := zw.Write(out.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return gz.Bytes(), nil
}

// merge sorts spans, maps AS numbers to indexes, and joins adjacent or
// overlapping spans of the same AS.
func merge(spans []span, index map[uint32]uint32) []span {
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var out []span
	for _, s := range spans {
		s.as = index[s.as]
		if n := len(out); n > 0 && out[n-1].as == s.as && s.start <= out[n-1].end+1 {
			out[n-1].end = max(out[n-1].end, s.end)
			continue
		}
		if n := len(out); n > 0 && s.start <= out[n-1].end {
			s.start = out[n-1].end + 1 // overlap with another AS: keep the earlier one
			if s.start > s.end {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

// Decode reads the compact format.
func Decode(data []byte, origin string) (*DB, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("asn data: not in the compact format")
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 128<<20))
	if err != nil {
		return nil, fmt.Errorf("asn data: %w", err)
	}
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, errors.New("asn data: not in the compact format")
	}
	r := reader{b: raw[len(magic):]}
	db := &DB{}
	n := r.uvarint()
	if n > 1<<22 {
		return nil, errors.New("asn data: implausible AS count")
	}
	db.ases = make([]Info, 0, n)
	var as uint64
	for range n {
		as += r.uvarint()
		if as > math.MaxUint32 {
			return nil, errors.New("asn data: AS number out of range")
		}
		db.ases = append(db.ases, Info{ASN: uint32(as), Country: r.str(), Name: r.str()})
	}
	nSmall := r.uvarint()
	if nSmall > 1<<20 {
		return nil, errors.New("asn data: implausible range count")
	}
	for range nSmall {
		a, b := r.addr16(), r.addr16()
		idx, err := r.index(len(db.ases))
		if err != nil {
			return nil, err
		}
		db.small = append(db.small, exact{a, b, idx})
	}
	for _, dst := range []*[]span{&db.v4, &db.v6} {
		n := r.uvarint()
		if n > 1<<24 {
			return nil, errors.New("asn data: implausible range count")
		}
		spans := make([]span, 0, n)
		var last uint64
		for range n {
			start := last + r.uvarint()
			end := start + r.uvarint()
			idx, err := r.index(len(db.ases))
			if err != nil {
				return nil, err
			}
			spans = append(spans, span{start, end, idx})
			last = end
		}
		*dst = spans
	}
	if r.err {
		return nil, errors.New("asn data: truncated")
	}
	sum := sha256.Sum256(data)
	db.Source = finding.DataSource{Name: "ip2asn", Origin: origin, Version: "sha256:" + hex.EncodeToString(sum[:])[:16]}
	return db, nil
}

type reader struct {
	b   []byte
	err bool
}

func (r *reader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = true
		r.b = nil
		return 0
	}
	r.b = r.b[n:]
	return v
}

// index reads an index into a table of n entries (n is at most 1<<22).
func (r *reader) index(n int) (uint32, error) {
	v := r.uvarint()
	if n < 0 || v >= uint64(n) {
		return 0, errors.New("asn data: bad AS index")
	}
	return uint32(v), nil //nolint:gosec // v < n <= 1<<22
}

func (r *reader) addr16() netip.Addr {
	if len(r.b) < 16 {
		r.err = true
		r.b = nil
		return netip.Addr{}
	}
	a := netip.AddrFrom16([16]byte(r.b[:16]))
	r.b = r.b[16:]
	return a
}

func (r *reader) str() string {
	n := r.uvarint()
	if n > uint64(len(r.b)) {
		r.err = true
		r.b = nil
		return ""
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s
}
