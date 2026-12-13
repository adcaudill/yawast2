package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Passkey signs in with a passkey (WebAuthn), through the headless browser:
// Chrome's virtual authenticator holds the credential, and answers the
// site's request for it when its sign-in page asks (a "sign in with a
// passkey" button, or the username first and then the passkey).
//
//	passkey:
//	  credential: {file: alice.passkey.json}   # as yawast auth passkey register writes it
//	  user: alice                               # for sign-ins that ask for the username first
//	  url: /user/login                          # the sign-in page, as for form
type Passkey struct {
	Credential Secret `yaml:"credential" json:"credential"`
	User       string `yaml:"user,omitempty" json:"user,omitempty"`
	URL        string `yaml:"url,omitempty" json:"url,omitempty"`
}

// PasskeyFile is a passkey as yawast stores it: what `yawast auth passkey
// register` writes, and what an account's credential holds. Binary values
// are base64url (unpadded), the private key standard base64 of its PKCS#8
// encoding (an ECDSA P-256 key, as WebAuthn's ES256).
type PasskeyFile struct {
	Version      int    `json:"version"`
	RPID         string `json:"rp_id"`
	CredentialID string `json:"credential_id"`
	PrivateKey   string `json:"private_key"`
	UserHandle   string `json:"user_handle,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	// Site is the page it was registered on, and Created when, for the
	// person reading the file.
	Site    string `json:"site,omitempty"`
	Created string `json:"created,omitempty"`
}

// PasskeyKey is a passkey ready for the virtual authenticator.
type PasskeyKey struct {
	RPID         string
	CredentialID []byte
	PrivateKey   []byte // PKCS#8
	UserHandle   []byte
	UserName     string
}

// ParsePasskey reads a passkey file's contents.
func ParsePasskey(s string) (*PasskeyKey, error) {
	var f PasskeyFile
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		return nil, errors.New("the passkey isn't a yawast passkey file (JSON, as yawast auth passkey register writes)")
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("the passkey file's version is %d; this yawast reads version 1", f.Version)
	}
	k := &PasskeyKey{RPID: f.RPID, UserName: f.UserName}
	var err error
	if k.CredentialID, err = b64url(f.CredentialID); err != nil || len(k.CredentialID) == 0 {
		return nil, errors.New("the passkey's credential_id isn't base64url")
	}
	if f.UserHandle != "" {
		if k.UserHandle, err = b64url(f.UserHandle); err != nil {
			return nil, errors.New("the passkey's user_handle isn't base64url")
		}
	}
	if k.PrivateKey, err = base64.StdEncoding.DecodeString(f.PrivateKey); err != nil {
		return nil, errors.New("the passkey's private_key isn't base64")
	}
	key, err := x509.ParsePKCS8PrivateKey(k.PrivateKey)
	if err != nil {
		return nil, errors.New("the passkey's private_key isn't a PKCS#8 key")
	}
	if ec, ok := key.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the passkey's private_key isn't an ECDSA P-256 key (WebAuthn's ES256, which Chrome's authenticator uses)")
	}
	if f.RPID == "" || strings.ContainsAny(f.RPID, "/: ") {
		return nil, fmt.Errorf("the passkey's rp_id %q isn't a domain", f.RPID)
	}
	return k, nil
}

// File returns the key as a passkey file.
func (k *PasskeyKey) File() PasskeyFile {
	f := PasskeyFile{Version: 1, RPID: k.RPID, UserName: k.UserName,
		CredentialID: base64.RawURLEncoding.EncodeToString(k.CredentialID),
		PrivateKey:   base64.StdEncoding.EncodeToString(k.PrivateKey)}
	if len(k.UserHandle) > 0 {
		f.UserHandle = base64.RawURLEncoding.EncodeToString(k.UserHandle)
	}
	return f
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// PasskeyKey returns the account's passkey: its sign-in method's, or the
// one its form sign-in offers as a second factor.
func (a *Account) PasskeyKey() (*PasskeyKey, bool) {
	var s *Secret
	switch {
	case a == nil:
		return nil, false
	case a.Passkey != nil:
		s = &a.Passkey.Credential
	case a.Form != nil && a.Form.Passkey != nil:
		s = a.Form.Passkey
	default:
		return nil, false
	}
	k, err := ParsePasskey(s.Value())
	return k, err == nil
}
