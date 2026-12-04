package tlsprobe

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// IANA's TLS registries and Mozilla's server-side TLS guidelines, embedded
// and refreshed by scripts/update-tls-data.sh.
var (
	//go:embed data/cipher-suites.csv
	suitesCSV []byte
	//go:embed data/groups.csv
	groupsCSV []byte
	//go:embed data/signature-schemes.csv
	sigSchemesCSV []byte
	//go:embed data/mozilla-guidelines.json
	mozillaJSON []byte
)

// Protocol versions.
const (
	SSL20 uint16 = 0x0002
	SSL30 uint16 = 0x0300
	TLS10 uint16 = 0x0301
	TLS11 uint16 = 0x0302
	TLS12 uint16 = 0x0303
	TLS13 uint16 = 0x0304
)

// VersionName names a protocol version.
func VersionName(v uint16) string {
	switch v {
	case SSL20:
		return "SSL 2.0"
	case SSL30:
		return "SSL 3.0"
	case TLS10:
		return "TLS 1.0"
	case TLS11:
		return "TLS 1.1"
	case TLS12:
		return "TLS 1.2"
	case TLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// Suite is a cipher suite and the properties its IANA name encodes.
type Suite struct {
	ID   uint16
	Name string
	// KeyExchange is the key exchange: RSA, DH, DHE, ECDH, ECDHE, PSK
	// variants, or "TLS13" for TLS 1.3 suites (which do not name one).
	KeyExchange string
	Cipher      string // the bulk cipher part of the name, e.g. AES_128_GCM
	TLS13       bool
	Export      bool
	Anonymous   bool // no authentication
	NullCipher  bool // no encryption
	AEAD        bool
	CBC         bool
	RC4         bool
	DES         bool // single DES (including DES40)
	TripleDES   bool
	RC2         bool
	IDEA        bool
	CCM8        bool // 64-bit authentication tag
}

// ForwardSecret reports whether the key exchange is ephemeral.
func (s Suite) ForwardSecret() bool {
	return s.TLS13 || strings.HasPrefix(s.KeyExchange, "DHE") || strings.HasPrefix(s.KeyExchange, "ECDHE")
}

// Ephemeral key exchange families.
func (s Suite) DHE() bool   { return strings.HasPrefix(s.KeyExchange, "DHE") }
func (s Suite) ECDHE() bool { return strings.HasPrefix(s.KeyExchange, "ECDHE") }

func classify(id uint16, name string) Suite {
	s := Suite{ID: id, Name: name}
	kx, cipher, found := strings.Cut(strings.TrimPrefix(name, "TLS_"), "_WITH_")
	if !found {
		// TLS 1.3 suites name only the AEAD and hash (TLS_AES_128_GCM_SHA256),
		// or a hash alone for the integrity-only suites (TLS_SHA256_SHA256).
		s.TLS13, s.KeyExchange, cipher = true, "TLS13", strings.TrimPrefix(name, "TLS_")
		if strings.HasPrefix(cipher, "SHA") {
			s.NullCipher = true
		}
	} else {
		s.KeyExchange = strings.TrimSuffix(strings.TrimSuffix(kx, "_EXPORT1024"), "_EXPORT")
	}
	s.Cipher = cipher
	s.Export = strings.Contains(name, "EXPORT") || strings.Contains(cipher, "_40") || strings.Contains(cipher, "DES40")
	s.Anonymous = strings.Contains(kx, "anon") || strings.HasPrefix(name, "TLS_NULL_WITH")
	s.NullCipher = s.NullCipher || strings.HasPrefix(cipher, "NULL")
	s.AEAD = strings.Contains(cipher, "GCM") || strings.Contains(cipher, "CCM") ||
		strings.Contains(cipher, "POLY1305") || strings.Contains(cipher, "MGM") || strings.Contains(cipher, "AEGIS")
	s.CBC = strings.Contains(cipher, "CBC")
	s.RC4 = strings.HasPrefix(cipher, "RC4")
	s.TripleDES = strings.Contains(cipher, "3DES")
	s.DES = !s.TripleDES && strings.HasPrefix(cipher, "DES")
	s.RC2 = strings.HasPrefix(cipher, "RC2")
	s.IDEA = strings.HasPrefix(cipher, "IDEA")
	s.CCM8 = strings.Contains(cipher, "CCM_8")
	return s
}

// Group is a named group (elliptic curve, finite-field group, or hybrid).
type Group struct {
	ID   uint16
	Name string
}

// PostQuantum reports whether the group includes ML-KEM (or its Kyber
// predecessor).
func (g Group) PostQuantum() bool {
	n := strings.ToUpper(g.Name)
	return strings.Contains(n, "MLKEM") || strings.Contains(n, "KYBER")
}

// Weak reports groups below 256 bits, binary (characteristic-2) curves, and
// the explicit-curve placeholders.
func (g Group) Weak() bool {
	switch {
	case g.ID >= 1 && g.ID <= 14: // sect163k1 ... sect571r1: binary curves
		return true
	case g.ID >= 15 && g.ID <= 21: // secp160k1 ... secp224r1
		return true
	case g.ID == 0xFF01 || g.ID == 0xFF02: // arbitrary explicit prime / char2 curves
		return true
	}
	return false
}

// Registry holds the IANA registries.
type Registry struct {
	Suites     []Suite // by ID
	suiteByID  map[uint16]Suite
	groups     map[uint16]Group
	GroupList  []Group // by ID
	sigSchemes map[uint16]string
}

var (
	regOnce sync.Once
	reg     *Registry
	regErr  error
)

// Default returns the embedded registries (parsed once).
func Default() (*Registry, error) {
	regOnce.Do(func() { reg, regErr = parseRegistry() })
	return reg, regErr
}

// parseValue reads a single code point: "0x13,0x01", "29", or "0x0403";
// ranges and other forms are rejected.
func parseValue(v string) (uint16, bool) {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "-*") {
		return 0, false
	}
	if a, b, ok := strings.Cut(v, ","); ok {
		hi, err1 := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 8)
		lo, err2 := strconv.ParseUint(strings.TrimPrefix(b, "0x"), 16, 8)
		if err1 != nil || err2 != nil {
			return 0, false
		}
		return uint16(hi)<<8 | uint16(lo), true
	}
	base := 10
	if strings.HasPrefix(v, "0x") {
		base, v = 16, v[2:]
	}
	n, err := strconv.ParseUint(v, base, 16)
	return uint16(n), err == nil
}

func readCSV(data []byte) ([][]string, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		if err == nil {
			err = fmt.Errorf("no rows")
		}
		return nil, fmt.Errorf("registry CSV: %w", err)
	}
	return rows[1:], nil
}

func parseRegistry() (*Registry, error) {
	r := &Registry{suiteByID: map[uint16]Suite{}, groups: map[uint16]Group{}, sigSchemes: map[uint16]string{}}
	rows, err := readCSV(suitesCSV)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, ok := parseValue(row[0])
		if !ok || len(row) < 2 || !strings.HasPrefix(row[1], "TLS_") || strings.Contains(row[1], "SCSV") {
			continue
		}
		s := classify(id, row[1])
		r.Suites = append(r.Suites, s)
		r.suiteByID[id] = s
	}
	rows, err = readCSV(groupsCSV)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, ok := parseValue(row[0])
		if !ok || len(row) < 2 || row[1] == "" || strings.HasPrefix(row[1], "Reserved") || strings.HasPrefix(row[1], "Unassigned") {
			continue
		}
		name, _, _ := strings.Cut(row[1], " ")
		g := Group{ID: id, Name: name}
		r.groups[id] = g
		r.GroupList = append(r.GroupList, g)
	}
	rows, err = readCSV(sigSchemesCSV)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		id, ok := parseValue(row[0])
		if ok && len(row) > 1 && !strings.HasPrefix(row[1], "Reserved") && !strings.HasPrefix(row[1], "Unassigned") {
			r.sigSchemes[id] = row[1]
		}
	}
	sort.Slice(r.Suites, func(i, j int) bool { return r.Suites[i].ID < r.Suites[j].ID })
	sort.Slice(r.GroupList, func(i, j int) bool { return r.GroupList[i].ID < r.GroupList[j].ID })
	if len(r.Suites) < 300 || len(r.GroupList) < 30 || len(r.sigSchemes) < 20 {
		return nil, fmt.Errorf("registries look truncated: %d suites, %d groups, %d signature schemes",
			len(r.Suites), len(r.GroupList), len(r.sigSchemes))
	}
	return r, nil
}

// Suite returns the suite with the given code point.
func (r *Registry) Suite(id uint16) (Suite, bool) {
	s, ok := r.suiteByID[id]
	return s, ok
}

// SuiteName names a code point, falling back to hex.
func (r *Registry) SuiteName(id uint16) string {
	if s, ok := r.suiteByID[id]; ok {
		return s.Name
	}
	return fmt.Sprintf("0x%04X", id)
}

// Group returns the group with the given code point.
func (r *Registry) Group(id uint16) Group {
	if g, ok := r.groups[id]; ok {
		return g
	}
	return Group{ID: id, Name: fmt.Sprintf("0x%04X", id)}
}

// SigSchemeName names a signature scheme; TLS 1.2's legacy (hash,
// signature) pairs not in the registry are named from their parts.
func (r *Registry) SigSchemeName(id uint16) string {
	if n, ok := r.sigSchemes[id]; ok {
		return n
	}
	hashes := map[byte]string{1: "md5", 2: "sha1", 3: "sha224", 4: "sha256", 5: "sha384", 6: "sha512"}
	sigs := map[byte]string{1: "rsa", 2: "dsa", 3: "ecdsa"}
	if h, ok := hashes[byte(id>>8)]; ok {
		if s, ok := sigs[byte(id&0xff)]; ok {
			return s + "_" + h
		}
	}
	return fmt.Sprintf("0x%04X", id)
}

// WeakSigScheme reports signature schemes using MD5 or SHA-1 (or SHA-224).
func (r *Registry) WeakSigScheme(id uint16) bool {
	n := strings.ToLower(r.SigSchemeName(id))
	return strings.Contains(n, "md5") || strings.Contains(n, "sha1") || strings.Contains(n, "sha224")
}

// Profile is one of Mozilla's server-side TLS configurations.
type Profile struct {
	Name     string
	Versions map[uint16]bool
	Suites   map[string]bool // IANA names, TLS 1.2 and earlier
	Suites13 map[string]bool
	Groups   map[string]bool // IANA names
	DHBits   int
}

// MozillaProfiles returns Mozilla's profiles, strictest first, and the
// guidelines' version.
func MozillaProfiles() ([]Profile, string, error) {
	var doc struct {
		Version        any `json:"version"`
		Configurations map[string]struct {
			Ciphers struct {
				IANA []string `json:"iana"`
			} `json:"ciphers"`
			Ciphersuites []string `json:"ciphersuites"`
			TLSVersions  []string `json:"tls_versions"`
			TLSCurves    []string `json:"tls_curves"`
			DHParamSize  int      `json:"dh_param_size"`
		} `json:"configurations"`
	}
	if err := json.Unmarshal(mozillaJSON, &doc); err != nil {
		return nil, "", fmt.Errorf("mozilla guidelines: %w", err)
	}
	versions := map[string]uint16{"SSLv3": SSL30, "TLSv1": TLS10, "TLSv1.1": TLS11, "TLSv1.2": TLS12, "TLSv1.3": TLS13}
	curves := map[string]string{"prime256v1": "secp256r1", "X25519": "x25519", "X448": "x448"}
	var out []Profile
	for _, name := range []string{"modern", "intermediate", "old"} {
		c, ok := doc.Configurations[name]
		if !ok {
			continue
		}
		p := Profile{Name: name, Versions: map[uint16]bool{}, Suites: map[string]bool{}, Suites13: map[string]bool{},
			Groups: map[string]bool{}, DHBits: c.DHParamSize}
		for _, v := range c.TLSVersions {
			p.Versions[versions[v]] = true
		}
		for _, s := range c.Ciphers.IANA {
			p.Suites[s] = true
		}
		for _, s := range c.Ciphersuites {
			p.Suites13[s] = true
		}
		for _, g := range c.TLSCurves {
			if n, ok := curves[g]; ok {
				g = n
			}
			p.Groups[g] = true
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("mozilla guidelines: no configurations")
	}
	return out, fmt.Sprint(doc.Version), nil
}
