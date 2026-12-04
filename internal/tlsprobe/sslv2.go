package tlsprobe

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"
)

// SSLv2Ciphers are the SSL 2.0 cipher specs, by their 3-byte codes.
var SSLv2Ciphers = map[uint32]string{
	0x010080: "SSL_CK_RC4_128_WITH_MD5",
	0x020080: "SSL_CK_RC4_128_EXPORT40_WITH_MD5",
	0x030080: "SSL_CK_RC2_128_CBC_WITH_MD5",
	0x040080: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
	0x050080: "SSL_CK_IDEA_128_CBC_WITH_MD5",
	0x060040: "SSL_CK_DES_64_CBC_WITH_MD5",
	0x0700C0: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
}

// sslv2Hello is an SSL 2.0 CLIENT-HELLO offering every SSL 2.0 cipher.
func sslv2Hello() []byte {
	var specs []byte
	for _, c := range []uint32{0x010080, 0x020080, 0x030080, 0x040080, 0x050080, 0x060040, 0x0700C0} {
		specs = append(specs, binary.BigEndian.AppendUint32(nil, c)[1:]...)
	}
	challenge := make([]byte, 16)
	_, _ = rand.Read(challenge)
	msg := []byte{1, 0x00, 0x02, 0, byte(len(specs)), 0, 0, 0, 16} //nolint:gosec // 21 bytes of specs
	msg = append(append(msg, specs...), challenge...)
	return append([]byte{0x80, byte(len(msg))}, msg...) //nolint:gosec // the message is 46 bytes
}

// readSSLv2 reads an SSL 2.0 SERVER-HELLO and returns its cipher specs, or
// ok=false if the reply is not one.
func readSSLv2(r io.Reader, deadline time.Time) (ciphers []uint32, ok bool) {
	head := make([]byte, 2)
	if time.Now().After(deadline) {
		return nil, false
	}
	if _, err := io.ReadFull(r, head); err != nil || head[0]&0x80 == 0 {
		return nil, false
	}
	n := int(head[0]&0x7f)<<8 | int(head[1])
	if n < 11 || n > 1<<15 {
		return nil, false
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil || msg[0] != 4 { // SERVER-HELLO
		return nil, false
	}
	certLen := int(msg[5])<<8 | int(msg[6])
	specLen := int(msg[7])<<8 | int(msg[8])
	if 11+certLen+specLen > len(msg) || specLen%3 != 0 {
		return nil, false
	}
	specs := msg[11+certLen : 11+certLen+specLen]
	for i := 0; i+3 <= len(specs); i += 3 {
		ciphers = append(ciphers, uint32(specs[i])<<16|uint32(specs[i+1])<<8|uint32(specs[i+2]))
	}
	return ciphers, true
}
