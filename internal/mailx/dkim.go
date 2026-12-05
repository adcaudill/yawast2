package mailx

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
)

// Selectors are common DKIM selectors, tried because selectors cannot be
// listed: those of large mail providers and sending services, and generic
// names. Finding none proves nothing.
var Selectors = []string{
	"default", "dkim", "mail", "email", "smtp", "mx", "key1", "key2", "selector", "s1", "s2", "k1", "k2", "k3",
	"selector1", "selector2", // Microsoft 365
	"google",            // Google Workspace
	"fm1", "fm2", "fm3", // Fastmail
	"protonmail", "protonmail2", "protonmail3", // Proton
	"zoho", "zmail", // Zoho
	"mxvault", "everlytickey1", "everlytickey2", // Everlytic
	"mandrill", "mailjet", "mte1", "mte2", "pm", "smtpapi", "mg", "mailo", "krs", // sending services
	"hs1", "hs2", // HubSpot
	"ctct1", "ctct2", // Constant Contact
	"cm", "dkim1", "dkim2", "sig1", "s1024", "s2048",
}

// DKIMKey is a parsed DKIM key record.
type DKIMKey struct {
	Type    string // rsa or ed25519
	Bits    int    // key size (256 for Ed25519)
	Revoked bool   // an empty p= tag: the key was withdrawn
	Testing bool   // t=y
	Hashes  []string
	Invalid string // why the record is unusable
}

// ParseDKIM parses a DKIM key record (RFC 6376 section 3.6.1).
func ParseDKIM(rec string) DKIMKey {
	tags, _, _ := Tags(rec)
	k := DKIMKey{Type: strings.ToLower(tags["k"])}
	if k.Type == "" {
		k.Type = "rsa"
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		k.Invalid = "v=" + v + " (must be DKIM1)"
		return k
	}
	for _, f := range strings.Split(tags["t"], ":") {
		if strings.TrimSpace(strings.ToLower(f)) == "y" {
			k.Testing = true
		}
	}
	if h := tags["h"]; h != "" {
		for _, x := range strings.Split(h, ":") {
			k.Hashes = append(k.Hashes, strings.ToLower(strings.TrimSpace(x)))
		}
	}
	p, ok := tags["p"]
	if !ok {
		k.Invalid = "no p= tag (public key)"
		return k
	}
	p = strings.Join(strings.Fields(p), "")
	if p == "" {
		k.Revoked = true
		return k
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		k.Invalid = "the key is not valid base64"
		return k
	}
	switch k.Type {
	case "rsa":
		var pub *rsa.PublicKey
		if key, err := x509.ParsePKIXPublicKey(der); err == nil {
			pub, _ = key.(*rsa.PublicKey)
		} else if key, err := x509.ParsePKCS1PublicKey(der); err == nil {
			pub = key
		}
		if pub == nil {
			k.Invalid = "the key is not an RSA public key"
			return k
		}
		k.Bits = pub.N.BitLen()
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			k.Invalid = fmt.Sprintf("an Ed25519 key must be %d bytes, not %d", ed25519.PublicKeySize, len(der))
			return k
		}
		k.Bits = 256
	default:
		k.Invalid = "unknown key type k=" + k.Type
	}
	return k
}

// SHA1Only reports whether the key may only be used with SHA-1 signatures.
func (k DKIMKey) SHA1Only() bool {
	return len(k.Hashes) > 0 && !strings.Contains(strings.Join(k.Hashes, ":"), "sha256")
}
