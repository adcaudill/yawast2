package tlscheck

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"testing"

	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

// echConfigFor builds an ECHConfig (draft-ietf-tls-esni, version 0xfe0d)
// for an X25519 key, with HKDF-SHA256 and AES-128-GCM, for publicName.
//
//nolint:gosec // lengths of a short test structure
func echConfigFor(pub []byte, publicName string) []byte {
	var c []byte
	c = append(c, 1)                             // config_id
	c = binary.BigEndian.AppendUint16(c, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)      // cipher suites
	c = binary.BigEndian.AppendUint16(c, 0x0001) // HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // AES-128-GCM
	c = append(c, 0)                             // maximum_name_length
	c = append(c, byte(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // extensions
	out := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c)))
	return append(out, c...)
}

//nolint:gosec // a short test structure
func echList(config []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

// TestECHHandshake: Go's TLS server with ECH keys accepts the right
// configuration, and rejects one with another key (sending its own to
// retry with), as Cloudflare's servers do (checked live on
// cloudflare-ech.com, defo.ie, tls-ech.dev, and crypto.cloudflare.com).
func TestECHHandshake(t *testing.T) {
	t.Parallel()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	config := echConfigFor(key.PublicKey().Bytes(), "public.test")
	root := tlsxtest.NewRoot(t, "ECH Root")
	leafKey := tlsxtest.Key(t)
	leaf, _ := root.Issue(t, tlsxtest.Template("ech.test", "public.test"), leafKey)
	srv := &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates:             []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey}},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key.Bytes(), SendAsRetry: true}}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	dial := func(ctx context.Context, a string, cfg *tls.Config) (*tls.ConnectionState, error) {
		d := tls.Dialer{Config: cfg}
		c, err := d.DialContext(ctx, "tcp", a)
		if err != nil {
			return nil, err
		}
		defer func() { _ = c.Close() }()
		st := c.(*tls.Conn).ConnectionState()
		return &st, nil
	}
	addr := ln.Addr().String()
	if r := echHandshake(context.Background(), dial, addr, "ech.test", echList(config), roots); !r.accepted {
		t.Errorf("the right configuration: %+v %v", r, r.err)
	}
	wrong := echList(echConfigFor(other.PublicKey().Bytes(), "public.test"))
	if r := echHandshake(context.Background(), dial, addr, "ech.test", wrong, roots); !r.rejected || !r.retry {
		t.Errorf("another key: %+v %v", r, r.err)
	}
}
