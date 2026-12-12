// Package oob finds what a target does out of band: payloads name hosts on
// an interactsh server (https://github.com/projectdiscovery/interactsh), and
// the DNS lookups and HTTP requests the target makes to them are read back
// from the server. The client is yawast's own, for the protocol only:
// register a public key and a correlation ID, poll for interactions (each
// encrypted with AES-CTR under a key wrapped with RSA-OAEP), deregister.
//
// Nothing is contacted unless the user asks (--oob): the server's operator
// sees the payload hosts and who looked them up. The hosts carry random IDs
// only, nothing of the target or the scan.
package oob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PublicServers are ProjectDiscovery's public interactsh servers, which
// --oob public uses (one that answers, tried in a random order).
var PublicServers = []string{"oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"}

// The lengths of a payload host's ID: the correlation ID the server files
// interactions under, then a nonce telling payloads apart (interactsh's
// defaults).
// interactsh-server matches only these alphabets (xid's for the
// correlation ID, z-base-32 for the nonce), not to take words in ordinary
// names for IDs: an ID of other letters is registered, but nothing is filed
// under it.
const (
	correlationLen      = 20
	nonceLen            = 13
	correlationAlphabet = "0123456789abcdefghijklmnopqrstuv"
	nonceAlphabet       = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

// Interaction is one contact with the server: a DNS lookup, an HTTP request,
// an SMTP message, and so on.
type Interaction struct {
	Protocol      string    `json:"protocol"`
	UniqueID      string    `json:"unique-id"`
	FullID        string    `json:"full-id"`
	QType         string    `json:"q-type,omitempty"`
	RawRequest    string    `json:"raw-request,omitempty"`
	RawResponse   string    `json:"raw-response,omitempty"`
	SMTPFrom      string    `json:"smtp-from,omitempty"`
	RemoteAddress string    `json:"remote-address"`
	Timestamp     time.Time `json:"timestamp"`
}

// Client is a registration with an interactsh server.
type Client struct {
	base        *url.URL
	domain      string // payload hosts' domain, when not the server's host
	token       string
	hc          *http.Client
	key         *rsa.PrivateKey
	correlation string
	secret      string
}

// Register registers with server: "public" (one of PublicServers), or a
// URL or host of a self-hosted interactsh-server. token is sent as its
// Authorization, if it requires one. hc carries the requests (the scan's
// client is not used: the server isn't the target).
func Register(ctx context.Context, server, token string, hc *http.Client) (*Client, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	servers := []string{server}
	if strings.EqualFold(server, "public") {
		servers = shuffled(PublicServers)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, s := range servers {
		base, err := serverURL(s)
		if err != nil {
			return nil, err
		}
		c := &Client{base: base, token: token, hc: hc, key: key,
			correlation: randomID(correlationLen, correlationAlphabet), secret: randomHex(16)}
		if err := c.register(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", base.Host, err))
			continue
		}
		return c, nil
	}
	return nil, errors.Join(errs...)
}

// serverURL reads a server as given: a host (HTTPS) or a URL.
func serverURL(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("no OOB server")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("OOB server %q: want a host or an http(s) URL", s)
	}
	u.Path, u.RawQuery, u.Fragment = strings.TrimRight(u.Path, "/"), "", ""
	return u, nil
}

// Server is the server registered with.
func (c *Client) Server() string { return c.base.Host }

// Domain is the domain payload hosts are under: the server's host, unless
// SetDomain said otherwise.
func (c *Client) Domain() string {
	if c.domain != "" {
		return c.domain
	}
	return c.base.Hostname()
}

// SetDomain puts payload hosts under domain, for a server whose API is
// reached by another name (an address, a port forwarded) than the domain
// it answers DNS for.
func (c *Client) SetDomain(domain string) { c.domain = strings.ToLower(strings.Trim(domain, ". ")) }

// NewHost returns a new payload host, and the ID the server reports its
// interactions under.
func (c *Client) NewHost() (id, host string) {
	id = c.correlation + randomID(nonceLen, nonceAlphabet)
	return id, id + "." + c.Domain()
}

func (c *Client) send(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	return c.hc.Do(req)
}

func (c *Client) register(ctx context.Context) error {
	der, err := x509.MarshalPKIXPublicKey(&c.key.PublicKey)
	if err != nil {
		return err
	}
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
	resp, err := c.send(ctx, http.MethodPost, "/register", map[string]string{
		"public-key": pub, "secret-key": c.secret, "correlation-id": c.correlation})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errors.New("the server wants a token (--oob-token), or another one")
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("registration refused: %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var r struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &r) != nil || r.Message != "registration successful" {
		return fmt.Errorf("registration not confirmed: %s", strings.TrimSpace(string(b)))
	}
	return nil
}

// Poll returns the interactions the server has had since the last poll.
func (c *Client) Poll(ctx context.Context) ([]Interaction, error) {
	resp, err := c.send(ctx, http.MethodGet, "/poll?id="+url.QueryEscape(c.correlation)+"&secret="+url.QueryEscape(c.secret), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, fmt.Errorf("poll: %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var pr struct {
		Data   []string `json:"data"`
		AESKey string   `json:"aes_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&pr); err != nil {
		return nil, fmt.Errorf("poll: %w", err)
	}
	if len(pr.Data) == 0 {
		return nil, nil
	}
	key, err := c.unwrapKey(pr.AESKey)
	if err != nil {
		return nil, err
	}
	var out []Interaction
	for _, d := range pr.Data {
		plain, err := decrypt(key, d)
		if err != nil {
			continue
		}
		var i Interaction
		if json.Unmarshal(bytes.TrimSpace(plain), &i) == nil {
			i.UniqueID, i.FullID = strings.ToLower(i.UniqueID), strings.ToLower(i.FullID)
			out = append(out, i)
		}
	}
	return out, nil
}

// Close deregisters: the server forgets the correlation ID.
func (c *Client) Close(ctx context.Context) error {
	resp, err := c.send(ctx, http.MethodPost, "/deregister", map[string]string{"correlation-id": c.correlation, "secret-key": c.secret})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("deregister: %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) unwrapKey(wrapped string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, fmt.Errorf("poll: the key: %w", err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, c.key, b, nil)
	if err != nil {
		return nil, fmt.Errorf("poll: the key: %w", err)
	}
	return key, nil
}

// decrypt reads one interaction: base64 of a 16-byte IV, then AES-CTR.
func decrypt(key []byte, msg string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(msg)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(b) < aes.BlockSize {
		return nil, errors.New("message too short")
	}
	out := make([]byte, len(b)-aes.BlockSize)
	cipher.NewCTR(block, b[:aes.BlockSize]).XORKeyStream(out, b[aes.BlockSize:])
	return out, nil
}

func randomID(n int, alphabet string) string {
	b := make([]byte, n)
	m := big.NewInt(int64(len(alphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, m)
		if err != nil {
			panic(err) // crypto/rand doesn't fail
		}
		b[i] = alphabet[v.Int64()]
	}
	return string(b)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func shuffled(in []string) []string {
	out := append([]string(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return out
}
