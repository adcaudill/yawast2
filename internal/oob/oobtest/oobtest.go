// Package oobtest is an interactsh server for tests: it speaks the
// protocol (registration, encrypted polls, deregistration), and Hit records
// an interaction as if a target had looked a payload host up or fetched it.
package oobtest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/oob"
)

// Server is a fake interactsh server.
type Server struct {
	*httptest.Server
	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey // correlation ID -> key
	queue   map[string][]any          // correlation ID -> interactions not yet polled
	Token   string                    // required Authorization, if set
	Polls   int
	Removed []string // deregistered correlation IDs
}

// New starts a fake server.
func New() *Server {
	s := &Server{keys: map[string]*rsa.PublicKey{}, queue: map[string][]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("GET /poll", s.poll)
	mux.HandleFunc("POST /deregister", s.deregister)
	s.Server = httptest.NewServer(mux)
	return s
}

func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	if s.Token != "" && r.Header.Get("Authorization") != s.Token {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	var req map[string]string
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	b, err := base64.StdEncoding.DecodeString(req["public-key"])
	if err != nil {
		http.Error(w, "bad key", http.StatusBadRequest)
		return
	}
	block, _ := pem.Decode(b)
	if block == nil {
		http.Error(w, "bad key", http.StatusBadRequest)
		return
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := k.(*rsa.PublicKey)
	if err != nil || !ok || !inAlphabet(req["correlation-id"], xidAlphabet) || len(req["correlation-id"]) != 20 || req["secret-key"] == "" {
		http.Error(w, "bad registration", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.keys[req["correlation-id"]] = pub
	s.mu.Unlock()
	_, _ = w.Write([]byte(`{"message":"registration successful"}`))
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	s.mu.Lock()
	s.Polls++
	pub := s.keys[id]
	items := s.queue[id]
	delete(s.queue, id)
	s.mu.Unlock()
	if pub == nil {
		http.Error(w, `{"error":"could not get correlation-id"}`, http.StatusBadRequest)
		return
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	wrapped, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	block, _ := aes.NewCipher(key)
	data := []string{}
	for _, it := range items {
		plain, _ := json.Marshal(it)
		iv := make([]byte, aes.BlockSize)
		_, _ = rand.Read(iv)
		out := make([]byte, len(plain))
		cipher.NewCTR(block, iv).XORKeyStream(out, plain)
		data = append(data, base64.StdEncoding.EncodeToString(append(iv, out...)))
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "extra": nil, "aes_key": base64.StdEncoding.EncodeToString(wrapped)})
}

func (s *Server) deregister(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	delete(s.keys, req["correlation-id"])
	s.Removed = append(s.Removed, req["correlation-id"])
	s.mu.Unlock()
	_, _ = w.Write([]byte(`{"message":"deregistration successful"}`))
}

// Domain is the domain payload hosts are under: the server's host.
func (s *Server) Domain() string {
	return strings.TrimPrefix(strings.Split(s.URL, "://")[1], "")
}

// Hit records an interaction with a payload host, as a target's DNS lookup
// ("dns") or HTTP request ("http"), from addr; raw is the request seen.
func (s *Server) Hit(host, protocol, addr, raw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The payload ID is the label (a name may have labels before it) that,
	// as interactsh-server has it, is a registered correlation ID in xid's
	// alphabet and a nonce in z-base-32's; other labels are ordinary names.
	label := ""
	for _, l := range strings.Split(strings.ToLower(host), ".") {
		if len(l) == 33 && inAlphabet(l[:20], xidAlphabet) && inAlphabet(l[20:], zbase32Alphabet) {
			if _, ok := s.keys[l[:20]]; ok {
				label = l
				break
			}
		}
	}
	if label == "" {
		return
	}
	corr := label[:20]
	s.queue[corr] = append(s.queue[corr], map[string]any{
		"protocol": protocol, "unique-id": label[:33], "full-id": strings.TrimSuffix(strings.ToLower(host), "."),
		"q-type": map[bool]string{true: "A", false: ""}[protocol == "dns"], "raw-request": raw,
		"remote-address": addr, "timestamp": time.Now().UTC(),
	})
}

const (
	xidAlphabet     = "0123456789abcdefghijklmnopqrstuv"
	zbase32Alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

func inAlphabet(s, alphabet string) bool {
	for _, c := range s {
		if !strings.ContainsRune(alphabet, c) {
			return false
		}
	}
	return true
}

// TestDomain is the domain of the payload hosts Session's sessions give.
const TestDomain = "oast.test"

// Session registers with s and returns a session that polls often, its
// payload hosts under TestDomain, for engine.Settings.OOB.
func (s *Server) Session(t testing.TB) *oob.Session {
	t.Helper()
	c, err := oob.Register(context.Background(), s.URL, s.Token, nil)
	if err != nil {
		t.Fatalf("oob register: %v", err)
	}
	c.SetDomain(TestDomain)
	return oob.NewSession(c, 20*time.Millisecond)
}

var hostRE = regexp.MustCompile(`(?i)[a-z0-9]{33}\.` + regexp.QuoteMeta(TestDomain))

// HitAll records an interaction for each payload host (under TestDomain)
// in text, as a target that looked them up or fetched them would; it
// returns how many it found.
func (s *Server) HitAll(text, protocol, addr string) int {
	hosts := hostRE.FindAllString(text, -1)
	for _, h := range hosts {
		s.Hit(h, protocol, addr, "")
	}
	return len(hosts)
}
