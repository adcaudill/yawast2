package knownkeys

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // ASP.NET's SHA1 validation is HMAC-SHA1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"path"
	"strings"
)

// MachineKey is an ASP.NET machineKey's validation key (the one ViewState
// MACs are made with), and where it comes from.
type MachineKey struct {
	Validation string // hex
	Decryption string // hex, for the evidence
	Source     string
}

// ASPNetKeys are machineKeys published in documentation and products'
// shipped configuration, which sites copied. (Microsoft reported, in
// February 2025, attackers using some 3,000 publicly disclosed keys; it
// published only their hashes, which can't verify a MAC.)
var ASPNetKeys = []MachineKey{
	// Microsoft's "How To: Configure MachineKey in ASP.NET 2.0" prints a
	// validationKey one hex digit short (127, across two lines), which
	// .NET can't use as printed; sites that copied it used forms of it
	// like this one (its first line and a digit), seen in a deployed
	// web.config with the page's decryptionKey.
	{"21F090935F6E49C2C797F69BBAAD8402ABD2EE0B667A8B44EA7DD4374267A75D77",
		"ABAA84D7EC4BB56D75D217CECFFB9628809BDB8BF91CFCD64568A145BE59719F",
		"Microsoft's \"How To: Configure MachineKey in ASP.NET 2.0\" (patterns & practices), as copied into deployed web.config files"},
	{"F9D1A2D3E1D3E2F7B3D9F90FF3965ABDAC304902", "F9D1A2D3E1D3E2F7B3D9F90FF3965ABDAC304902F8D923AC",
		"DNN Platform's release.config (its installer replaces it)"},
}

// viewStatePurpose is ASP.NET 4.5's primary purpose for page state.
const viewStatePurpose = "WebForms.HiddenFieldPageStatePersister.ClientState"

// ViewStatePage is what a page's ViewState MAC depends on: its
// __VIEWSTATEGENERATOR (legacy mode's modifier), and its path (4.5 mode
// derives the key from the page's directory and compiled type).
type ViewStatePage struct {
	Generator string // hex, as the page shows it
	Path      string // the page's URL path
}

// macHash is the HMAC hash for a MAC's length.
func macHash(n int) func() hash.Hash {
	switch n {
	case sha1.Size:
		return sha1.New
	case sha256.Size:
		return sha256.New
	case sha512.Size384:
		return sha512.New384
	case sha512.Size:
		return sha512.New
	}
	return nil
}

// ViewStateKey verifies a ViewState's MAC (the last macLen bytes of
// state) against the known machineKeys: an HMAC of the state and the
// generator modifier, under the validation key (legacy mode) or under a
// key derived from it for the page (4.5 mode), for the page at the root of an application at
// "/" or at its first path segment.
func ViewStateKey(state []byte, macLen int, page ViewStatePage) (MachineKey, string, bool) {
	h := macHash(macLen)
	if h == nil || len(state) <= macLen {
		return MachineKey{}, "", false
	}
	data, mac := state[:len(state)-macLen], state[len(state)-macLen:]
	var modifier []byte
	if g, err := hex.DecodeString(page.Generator); err == nil && len(g) == 4 {
		modifier = []byte{g[3], g[2], g[1], g[0]} // the hash as a little-endian uint32
	}
	for _, k := range ASPNetKeys {
		key, err := hex.DecodeString(k.Validation)
		if err != nil {
			continue
		}
		if modifier != nil && hmacEqual(h, key, mac, data, modifier) {
			return k, "legacy (pre-4.5) ViewState MAC, with the page's __VIEWSTATEGENERATOR", true
		}
		// 4.5 mode: the same data (with the modifier, unencrypted), under
		// a key derived for the page.
		for _, p := range purposes(page.Path) {
			derived := sp800108(key, []byte(viewStatePurpose), p, len(key))
			if modifier != nil && hmacEqual(h, derived, mac, data, modifier) {
				return k, "ASP.NET 4.5 ViewState MAC (key derived for the page)", true
			}
		}
	}
	return MachineKey{}, "", false
}

func hmacEqual(h func() hash.Hash, key, want []byte, parts ...[]byte) bool {
	m := hmac.New(h, key)
	for _, p := range parts {
		m.Write(p)
	}
	return hmac.Equal(m.Sum(nil), want)
}

// purposes are the 4.5 specific purposes for a page path: its virtual
// directory (TemplateSourceDirectory, the same wherever the application is
// rooted) and its compiled type's name (<path from the application root>_aspx),
// in upper case, for an application at "/" and at the path's first
// segment.
func purposes(p string) [][]byte {
	if !strings.HasPrefix(p, "/") {
		return nil
	}
	if strings.HasSuffix(p, "/") {
		p += "default.aspx"
	}
	dir := "TemplateSourceDirectory: " + strings.ToUpper(path.Dir(p))
	rels := []string{strings.TrimPrefix(p, "/")}
	if i := strings.Index(p[1:], "/"); i > 0 {
		rels = append(rels, p[i+2:])
	}
	var out [][]byte
	for _, rel := range rels {
		typ := strings.NewReplacer("/", "_", ".", "_", "-", "_").Replace(rel)
		out = append(out, binaryStrings(dir, "Type: "+strings.ToUpper(typ)))
	}
	return out
}

// binaryStrings writes strings as .NET's BinaryWriter.Write(string) does:
// a 7-bit encoded UTF-8 length, then the bytes.
func binaryStrings(ss ...string) []byte {
	var b []byte
	for _, s := range ss {
		n := uint64(len(s))
		for n >= 0x80 {
			b = append(b, byte(n)|0x80)
			n >>= 7
		}
		b = append(b, byte(n))
		b = append(b, s...)
	}
	return b
}

// sp800108 is NIST SP 800-108's key derivation in counter mode with
// HMAC-SHA512, as ASP.NET 4.5 derives purpose keys: blocks of
// HMAC(key, i || label || 0x00 || context || L), L the output's bits.
func sp800108(key, label, context []byte, n int) []byte {
	var out []byte
	for i := uint32(1); len(out) < n; i++ {
		m := hmac.New(sha512.New, key)
		m.Write(binary.BigEndian.AppendUint32(nil, i))
		m.Write(label)
		m.Write([]byte{0})
		m.Write(context)
		m.Write(binary.BigEndian.AppendUint32(nil, uint32(n*8))) //nolint:gosec // key lengths, far below 2^29
		out = m.Sum(out)
	}
	return out[:n]
}
