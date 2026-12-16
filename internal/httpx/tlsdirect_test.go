package httpx

import (
	"context"
	"errors"
	"net"
	"testing"
)

// TestTLSHandshakeWithFailedPrepare: a STARTTLS exchange that fails
// returns its error (it once closed a nil connection and panicked).
func TestTLSHandshakeWithFailedPrepare(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("STARTTLS refused")
	_, err = c.TLSHandshakeWith(context.Background(), ln.Addr().String(), nil, func(context.Context, net.Conn) (net.Conn, error) {
		return nil, refused
	})
	if !errors.Is(err, refused) {
		t.Errorf("err %v", err)
	}
}
