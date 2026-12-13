package httpx

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // HTTP Digest's MD5, in a test server
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf16"
)

func md5hex(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec // as above
	return hex.EncodeToString(h[:])
}

// digestServer checks RFC 7616 Digest (MD5, qop auth) for user:password.
func digestServer(t *testing.T, user, password string, challenges *atomic.Int64) *httptest.Server {
	t.Helper()
	const realm, nonce = "lab", "dcd98b7102dd2f0e8b11d0f600bfb0c093"
	field := regexp.MustCompile(`(\w+)="?([^",]*)"?`)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Digest ")
		if ok {
			f := map[string]string{}
			for _, m := range field.FindAllStringSubmatch(auth, -1) {
				f[m[1]] = m[2]
			}
			ha1 := md5hex(user + ":" + realm + ":" + password)
			ha2 := md5hex(r.Method + ":" + f["uri"])
			want := md5hex(ha1 + ":" + nonce + ":" + f["nc"] + ":" + f["cnonce"] + ":" + f["qop"] + ":" + ha2)
			if f["username"] == user && f["response"] == want {
				fmt.Fprint(w, "welcome")
				return
			}
		}
		challenges.Add(1)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm=%q, qop="auth", nonce=%q, algorithm=MD5`, realm, nonce))
		w.WriteHeader(http.StatusUnauthorized)
	}))
}

func TestChallengeDigest(t *testing.T) {
	t.Parallel()
	var challenges atomic.Int64
	srv := digestServer(t, "ops", "digest-pass-1", &challenges)
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Challenge: &Challenge{Scheme: SchemeDigest, User: "ops", Password: "digest-pass-1"}})
	for i := range 5 {
		ex, err := c.Get(context.Background(), srv.URL+fmt.Sprintf("/p%d", i))
		if err != nil || string(ex.Body) != "welcome" {
			t.Fatalf("request %d: %v %s", i, err, ex.Body)
		}
	}
	// The challenge is remembered: only the first request met it.
	if n := challenges.Load(); n != 1 {
		t.Errorf("challenged %d times", n)
	}
	// Wrong password: the 401 comes back.
	c.SetSession(&Session{Challenge: &Challenge{Scheme: SchemeDigest, User: "ops", Password: "wrong"}})
	if ex, err := c.Get(context.Background(), srv.URL+"/"); err != nil || ex.Response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %v %v", err, ex)
	}
}

// ntlmChallenge is a minimal NTLM CHALLENGE_MESSAGE: Unicode, NTLM,
// extended session security, and an empty target info list.
func ntlmChallenge() []byte {
	var b bytes.Buffer
	b.WriteString("NTLMSSP\x00")
	le := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	le(uint32(2))
	le([]uint16{0, 0}) // target name: none
	le(uint32(0))
	le(uint32(0x1 | 0x200 | 0x80000 | 0x800000))
	b.WriteString("\x01\x23\x45\x67\x89\xab\xcd\xef") // server challenge
	b.Write(make([]byte, 8))
	le([]uint16{4, 4}) // target info: 4 bytes at offset 48
	le(uint32(48))
	b.Write([]byte{0, 0, 0, 0}) // MsvAvEOL
	return b.Bytes()
}

// ntlmServer authenticates connections by NTLM handshake, as IIS does: a
// connection that completed one is served; the handshake's three
// requests must share a connection. It checks the AUTHENTICATE message
// names user, not its response (there is no server-side NTLM here).
type ntlmServer struct {
	mu        sync.Mutex
	state     map[string]int // remote address → 1 challenged, 2 authenticated
	handshake atomic.Int64
	basic     atomic.Bool
}

func (s *ntlmServer) handler(user string) http.Handler {
	s.state = map[string]int{}
	name := utf16.Encode([]rune(strings.ToUpper(user)))
	var want bytes.Buffer
	_ = binary.Write(&want, binary.LittleEndian, name)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Basic ") {
			s.basic.Store(true)
		}
		tok, isNTLM := strings.CutPrefix(auth, "NTLM ")
		msg, _ := base64.StdEncoding.DecodeString(tok)
		switch {
		case s.state[r.RemoteAddr] == 2 && !isNTLM:
			fmt.Fprint(w, "welcome")
			return
		case isNTLM && len(msg) > 12 && msg[8] == 1:
			s.state[r.RemoteAddr] = 1
			s.handshake.Add(1)
			w.Header().Set("WWW-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(ntlmChallenge()))
		case isNTLM && len(msg) > 12 && msg[8] == 3 && s.state[r.RemoteAddr] == 1 &&
			bytes.Contains(bytes.ToUpper(msg), bytes.ToUpper(want.Bytes())):
			s.state[r.RemoteAddr] = 2
			fmt.Fprint(w, "welcome")
			return
		default:
			delete(s.state, r.RemoteAddr)
			w.Header().Set("WWW-Authenticate", "NTLM")
		}
		// A body, as servers send with a 401: unread, it would hold the
		// connection.
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "sign in, please\n")
	})
}

// NTLM through the client, from several goroutines at once: every request
// is served, the handshake is done once (the connection stays
// authenticated), and the password never goes as Basic.
func TestChallengeNTLM(t *testing.T) {
	t.Parallel()
	s := &ntlmServer{}
	srv := httptest.NewServer(s.handler("alice"))
	defer srv.Close()
	c, err := New(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c.SetSession(&Session{Challenge: &Challenge{Scheme: SchemeNTLM, User: `LAB\alice`, Password: "ntlm-pass-1"}}) //nolint:gosec // a test account
	var wg sync.WaitGroup
	var failed atomic.Int64
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := strings.NewReader("x=1")
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+fmt.Sprintf("/p%d", i), body)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			ex, err := c.Do(req)
			if err != nil || string(ex.Body) != "welcome" {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := failed.Load(); n != 0 {
		t.Fatalf("%d requests not served", n)
	}
	if n := s.handshake.Load(); n != 1 {
		t.Errorf("%d handshakes", n)
	}
	if s.basic.Load() {
		t.Error("the password went as Basic")
	}
}

// A redirect to another host goes without the challenge's credentials.
func TestChallengeStaysOnHost(t *testing.T) {
	t.Parallel()
	var challenges atomic.Int64
	other := digestServer(t, "ops", "digest-pass-1", &challenges)
	defer other.Close()
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/", http.StatusFound)
	}))
	defer srv.Close()
	opts := DefaultOptions()
	opts.FollowRedirects = true
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ch := &Challenge{Scheme: SchemeDigest, User: "ops", Password: "digest-pass-1", SendsTo: func(h string) bool { return h == "127.0.0.1" }}
	c.SetSession(&Session{Challenge: ch, SendsTo: ch.SendsTo})
	ex, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if ex.Response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the redirect's host got the credentials: %d %s", ex.Response.StatusCode, ex.Body)
	}
}
