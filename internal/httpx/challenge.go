package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"

	ntlmssp "github.com/Azure/go-ntlmssp"
	"github.com/icholy/digest"
)

// Challenge schemes: credentials the server asks for by challenge and
// response, so they can't be sent as a header given in advance.
const (
	SchemeDigest = "digest" // HTTP Digest (RFC 7616): MD5 and SHA-256, qop auth
	SchemeNTLM   = "ntlm"   // NTLM, and Negotiate falling back to it (IIS)
)

// Challenge is a session's credentials for a challenge and response
// scheme. The client answers the server's 401 with them, on requests to
// hosts SendsTo allows (nil: the request's own host, whatever it is).
//
// Digest's challenge is remembered per host, so after the first request
// each one goes once, its response computed from the remembered nonce.
// NTLM authenticates a connection, in a handshake of three requests that
// must use the same one: an account's NTLM requests go one at a time over
// a single HTTP/1.1 connection per host, which stays authenticated, so
// after the first each is one request again.
type Challenge struct {
	Scheme         string
	User, Password string
	SendsTo        func(host string) bool

	once sync.Once
	rt   http.RoundTripper
}

type challengeCtxKey struct{}

// withChallenge returns ctx carrying ch for the transport.
func withChallenge(ctx context.Context, ch *Challenge) context.Context {
	return context.WithValue(ctx, challengeCtxKey{}, ch)
}

// challengeTransport answers challenges for requests that carry one, and
// sends others through base unchanged.
type challengeTransport struct {
	base *http.Transport
	// limit bounds the response body an NTLM request reads under its lock
	// (the client reads no more of it anyway).
	limit int64
}

func (t challengeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ch, _ := req.Context().Value(challengeCtxKey{}).(*Challenge)
	if ch == nil || (ch.SendsTo != nil && !ch.SendsTo(req.URL.Hostname())) {
		// A redirect to another host goes without the credentials.
		return t.base.RoundTrip(req)
	}
	return ch.roundTripper(t.base, t.limit).RoundTrip(req)
}

func (ch *Challenge) roundTripper(base *http.Transport, limit int64) http.RoundTripper {
	ch.once.Do(func() {
		switch ch.Scheme {
		case SchemeDigest:
			ch.rt = &digest.Transport{Username: ch.User, Password: ch.Password, Transport: base}
		case SchemeNTLM:
			tr := base.Clone()
			tr.MaxConnsPerHost = 1
			tr.MaxIdleConnsPerHost = 1
			tr.ForceAttemptHTTP2 = false // NTLM authenticates HTTP/1.1 connections
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			ch.rt = &ntlmRoundTripper{rt: tr, user: ch.User, password: ch.Password, limit: limit}
		default:
			ch.rt = base
		}
	})
	return ch.rt
}

// ntlmRoundTripper answers NTLM challenges (and Negotiate's, with NTLM
// tokens, as IIS falls back to). An account's requests go one at a time,
// over a transport with a single connection per host, and each response is
// read before the next is sent, so a handshake's three requests share the
// connection it authenticates. A request is first sent as it is: on a
// connection already authenticated, that's all it takes.
type ntlmRoundTripper struct {
	mu             sync.Mutex
	rt             http.RoundTripper
	user, password string
	limit          int64
}

func (n *ntlmRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	send := func(auth string) (*http.Response, error) {
		r := req.Clone(req.Context())
		r.Header.Del("Authorization")
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
		}
		resp, err := n.rt.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		return n.buffer(resp)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	resp, err := send("")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	scheme, _ := ntlmOffer(resp.Header)
	if scheme == "" {
		return resp, nil // not NTLM: the caller gets the 401
	}
	negotiate, err := ntlmssp.NewNegotiateMessage("", "")
	if err != nil {
		return resp, nil
	}
	challenged, err := send(scheme + " " + base64.StdEncoding.EncodeToString(negotiate))
	if err != nil {
		return nil, err
	}
	_, token := ntlmOffer(challenged.Header)
	challenge, err := base64.StdEncoding.DecodeString(token)
	if challenged.StatusCode != http.StatusUnauthorized || token == "" || err != nil {
		return challenged, nil // answered, or refused, without a challenge
	}
	authenticate, err := ntlmssp.NewAuthenticateMessage(challenge, n.user, n.password, nil)
	if err != nil {
		return resp, nil
	}
	return send(scheme + " " + base64.StdEncoding.EncodeToString(authenticate))
}

// buffer reads the response's body (up to the limit), freeing its
// connection for the next request.
func (n *ntlmRoundTripper) buffer(resp *http.Response) (*http.Response, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, n.limit+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

// ntlmOffer returns the scheme a 401 offers NTLM by (NTLM preferred, then
// Negotiate), and its token, if any.
func ntlmOffer(h http.Header) (scheme, token string) {
	for _, want := range []string{"NTLM", "Negotiate"} {
		for _, v := range h.Values("WWW-Authenticate") {
			s, t, _ := strings.Cut(strings.TrimSpace(v), " ")
			if strings.EqualFold(s, want) {
				return want, strings.TrimSpace(t)
			}
		}
	}
	return "", ""
}
