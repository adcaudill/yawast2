package tlsprobe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
)

// cipherState protects one direction of a connection: AES-GCM or AES-CBC
// with HMAC for TLS 1.0 to 1.2, or an AEAD with TLS 1.3's record format.
type cipherState struct {
	version uint16
	tls13   bool
	aead    cipher.AEAD
	iv      []byte // GCM fixed IV (4 bytes in TLS 1.2, 12 in TLS 1.3); CBC chained IV (TLS 1.0)
	block   cipher.Block
	mac     func() hash.Hash
	macKey  []byte
	seq     uint64
}

var errBadRecord = errors.New("tlsprobe: record failed to decrypt")

func newGCM(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // key lengths are fixed by the suite
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

func (c *cipherState) nextSeq() []byte {
	seq := binary.BigEndian.AppendUint64(nil, c.seq)
	c.seq++
	return seq
}

func (c *cipherState) nonce13(seq []byte) []byte {
	nonce := append([]byte{}, c.iv...)
	for i := range seq {
		nonce[len(nonce)-8+i] ^= seq[i]
	}
	return nonce
}

func pseudoHeader(seq []byte, typ byte, version uint16, n int) []byte {
	out := append(append([]byte{}, seq...), typ)
	out = binary.BigEndian.AppendUint16(out, version)
	return binary.BigEndian.AppendUint16(out, uint16(n)) //nolint:gosec // records are under 16 KB
}

func (c *cipherState) cbcMAC(seq []byte, typ byte, data []byte) []byte {
	h := hmac.New(c.mac, c.macKey)
	h.Write(pseudoHeader(seq, typ, c.version, len(data)))
	h.Write(data)
	return h.Sum(nil)
}

// seal protects a record's payload, returning the record type to send.
func (c *cipherState) seal(typ byte, plain []byte) (byte, []byte) {
	seq := c.nextSeq()
	switch {
	case c.tls13:
		inner := append(append([]byte{}, plain...), typ)
		n := len(inner) + c.aead.Overhead()
		hdr := binary.BigEndian.AppendUint16([]byte{recordAppData, 3, 3}, uint16(n)) //nolint:gosec // records are under 16 KB
		return recordAppData, c.aead.Seal(nil, c.nonce13(seq), inner, hdr)
	case c.aead != nil:
		nonce := append(append([]byte{}, c.iv...), seq...)
		return typ, c.aead.Seal(append([]byte{}, seq...), nonce, plain, pseudoHeader(seq, typ, c.version, len(plain)))
	}
	data := append(append([]byte{}, plain...), c.cbcMAC(seq, typ, plain)...)
	bs := c.block.BlockSize()
	pad := bs - 1 - len(data)%bs
	data = append(data, bytes.Repeat([]byte{byte(pad)}, pad+1)...) //nolint:gosec // pad < block size
	var iv, out []byte
	if c.version >= TLS11 {
		iv = make([]byte, bs)
		_, _ = rand.Read(iv)
		out = append(out, iv...)
	} else {
		iv = c.iv
	}
	ct := make([]byte, len(data))
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(ct, data)
	if c.version < TLS11 {
		c.iv = ct[len(ct)-bs:]
	}
	return typ, append(out, ct...)
}

// open removes a record's protection, returning the content type.
func (c *cipherState) open(hdr, payload []byte) (byte, []byte, error) {
	typ := hdr[0]
	seq := c.nextSeq()
	switch {
	case c.tls13:
		plain, err := c.aead.Open(nil, c.nonce13(seq), payload, hdr)
		if err != nil {
			return 0, nil, errBadRecord
		}
		i := len(plain) - 1
		for i >= 0 && plain[i] == 0 {
			i--
		}
		if i < 0 {
			return 0, nil, errBadRecord
		}
		return plain[i], plain[:i], nil
	case c.aead != nil:
		if len(payload) < 8+c.aead.Overhead() {
			return 0, nil, errBadRecord
		}
		nonce := append(append([]byte{}, c.iv...), payload[:8]...)
		n := len(payload) - 8 - c.aead.Overhead()
		plain, err := c.aead.Open(nil, nonce, payload[8:], pseudoHeader(seq, typ, c.version, n))
		if err != nil {
			return 0, nil, errBadRecord
		}
		return typ, plain, nil
	}
	bs := c.block.BlockSize()
	iv := c.iv
	if c.version >= TLS11 {
		if len(payload) < bs {
			return 0, nil, errBadRecord
		}
		iv, payload = payload[:bs], payload[bs:]
	}
	if len(payload) == 0 || len(payload)%bs != 0 {
		return 0, nil, errBadRecord
	}
	plain := make([]byte, len(payload))
	cipher.NewCBCDecrypter(c.block, iv).CryptBlocks(plain, payload)
	if c.version < TLS11 {
		c.iv = payload[len(payload)-bs:]
	}
	pad := int(plain[len(plain)-1])
	macLen := c.mac().Size()
	if pad+1+macLen > len(plain) {
		return 0, nil, errBadRecord
	}
	data := plain[:len(plain)-pad-1-macLen]
	mac := plain[len(data) : len(data)+macLen]
	if !hmac.Equal(mac, c.cbcMAC(seq, typ, data)) {
		return 0, nil, errBadRecord
	}
	return typ, data, nil
}

// sconn is a connection carrying a handshake the prober drives itself.
type sconn struct {
	conn       net.Conn
	version    uint16 // record-layer version written
	in, out    *cipherState
	pendingIn  *cipherState // installed when the server's ChangeCipherSpec arrives (TLS 1.2)
	hs         []byte       // handshake bytes not yet returned
	transcript []byte
}

func (s *sconn) readRecord() (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s.conn, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n > 1<<14+2048 {
		return 0, nil, ErrNoHandshake
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(s.conn, payload); err != nil {
		return 0, nil, err
	}
	if s.in != nil && (!s.in.tls13 || hdr[0] != recordCCS) {
		return s.in.open(hdr, payload)
	}
	return hdr[0], payload, nil
}

// readMessage returns the next handshake message, with its 4-byte header.
// A ChangeCipherSpec installs pendingIn; an alert is returned as *Alert.
// Application data is returned as errAppData.
func (s *sconn) readMessage() ([]byte, error) {
	for {
		if len(s.hs) >= 4 {
			l := int(s.hs[1])<<16 | int(s.hs[2])<<8 | int(s.hs[3])
			if len(s.hs) >= 4+l {
				msg := append([]byte{}, s.hs[:4+l]...)
				s.hs = s.hs[4+l:]
				return msg, nil
			}
		}
		typ, payload, err := s.readRecord()
		if err != nil {
			return nil, err
		}
		switch typ {
		case recordHandshake:
			s.hs = append(s.hs, payload...)
		case recordCCS:
			if s.pendingIn != nil {
				s.in, s.pendingIn = s.pendingIn, nil
			}
		case recordAlert:
			if len(payload) >= 2 {
				return nil, &Alert{payload[0], payload[1]}
			}
			return nil, ErrNoHandshake
		default:
			return nil, errAppData
		}
	}
}

var errAppData = errors.New("tlsprobe: application data during the handshake")

func (s *sconn) writeRecord(typ byte, payload []byte) error {
	if s.out != nil {
		typ, payload = s.out.seal(typ, payload)
	}
	_, err := s.conn.Write(wrapRecord(typ, s.version, payload))
	return err
}

// writeMessage sends a handshake message and adds it to the transcript.
func (s *sconn) writeMessage(msg []byte) error {
	s.transcript = append(s.transcript, msg...)
	return s.writeRecord(recordHandshake, msg)
}

// craft encrypts a CBC record whose plaintext (block-aligned, with MAC and
// padding) build returns, given the correct MAC of data and the block
// size: for probes that send malformed records.
func (c *cipherState) craft(typ byte, data []byte, build func(mac []byte, bs int) []byte) (byte, []byte) {
	seq := c.nextSeq()
	bs := c.block.BlockSize()
	plain := build(c.cbcMAC(seq, typ, data), bs)
	var iv, out []byte
	if c.version >= TLS11 {
		iv = make([]byte, bs)
		_, _ = rand.Read(iv)
		out = append(out, iv...)
	} else {
		iv = c.iv
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(ct, plain)
	if c.version < TLS11 {
		c.iv = ct[len(ct)-bs:]
	}
	return typ, append(out, ct...)
}
