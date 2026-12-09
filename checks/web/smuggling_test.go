package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeDesync is a front end and the server behind it, over raw TCP.
// front and back say how each frames a body: "cl" (Content-Length only),
// "te" (chunked when Transfer-Encoding is exactly "chunked", after
// spaces), "lenient" (chunked whatever whitespace surrounds it), or
// "reject" (the front end refuses any Transfer-Encoding but the plain
// one). The back end gets what the front end read; when it wants more, it
// waits, and the front end answers 504 after wait. slow makes every POST
// slow.
type fakeDesync struct {
	front, back string
	slow        bool
	wait        time.Duration
	// busy is how long the single worker behind the front end stays busy
	// after a request it waited on (or one containing stick, which the
	// front end answers at once): everything waits until then.
	busy  time.Duration
	stick string
	mu    *sync.Mutex
	until *time.Time
}

func (f fakeDesync) occupy() {
	if f.busy == 0 {
		return
	}
	f.mu.Lock()
	*f.until = time.Now().Add(f.busy)
	f.mu.Unlock()
}

func (f fakeDesync) queue() {
	if f.busy == 0 {
		return
	}
	f.mu.Lock()
	d := time.Until(*f.until)
	f.mu.Unlock()
	if d > 0 {
		time.Sleep(d)
	}
}

func teOf(head []string, mode string) (chunked, odd bool) {
	for _, l := range head[1:] {
		name, value, ok := strings.Cut(l, ":")
		if !ok || !strings.EqualFold(name, "Transfer-Encoding") {
			continue
		}
		trimmed := strings.Trim(value, " ")
		lenient := strings.Trim(value, " \t\v\f")
		switch mode {
		case "te", "reject", "alone":
			if trimmed == "chunked" {
				chunked = true
			} else {
				odd = true
			}
		case "lenient":
			if strings.EqualFold(lenient, "chunked") {
				chunked = true
			}
		}
	}
	return chunked, odd
}

func clOf(head []string) int {
	for _, l := range head[1:] {
		if name, value, ok := strings.Cut(l, ":"); ok && strings.EqualFold(name, "Content-Length") {
			n, _ := strconv.Atoi(strings.TrimSpace(value))
			return n
		}
	}
	return 0
}

// chunkedLen returns how many bytes of b a chunked body takes, or -1 when
// b ends before the body does, or -2 when it is malformed.
func chunkedLen(b []byte) int {
	i := 0
	for {
		j := strings.Index(string(b[i:]), "\r\n")
		if j < 0 {
			return -1
		}
		n, err := strconv.ParseInt(string(b[i:i+j]), 16, 32)
		if err != nil {
			return -2
		}
		i += j + 2
		if n == 0 {
			if len(b) < i+2 {
				return -1
			}
			return i + 2
		}
		if len(b) < i+int(n)+2 {
			return -1
		}
		i += int(n) + 2
	}
}

func (f fakeDesync) serve(t *testing.T) string {
	if f.mu == nil {
		f.mu, f.until = &sync.Mutex{}, new(time.Time)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
	return "http://" + l.Addr().String() + "/"
}

func (f fakeDesync) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	var head []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		head = append(head, line)
	}
	answer := func(status int, body string) {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(body), body)
	}
	if strings.HasPrefix(head[0], "GET") {
		answer(200, "<html><body>home</body></html>")
		return
	}
	if f.slow {
		time.Sleep(f.wait)
		answer(200, "slow")
		return
	}
	if f.stick != "" && strings.Contains(strings.Join(head, "\n"), f.stick) {
		f.occupy()
		answer(400, "bad request")
		return
	}
	f.queue()
	// What the front end reads.
	cl := clOf(head)
	chunked, odd := teOf(head, f.front)
	if f.front == "reject" && odd {
		answer(400, "bad request")
		return
	}
	var fwd []byte
	if chunked {
		buf, _ := br.Peek(br.Buffered())
		n := chunkedLen(buf)
		if n == -1 && f.front == "alone" {
			// A server alone, reading chunks: it waits for the rest
			// (the end of a chunk's line), then gives up.
			time.Sleep(f.wait)
			answer(400, "bad request")
			return
		}
		if n < 0 {
			answer(400, "bad chunk")
			return
		}
		fwd = buf[:n]
	} else {
		fwd = make([]byte, cl)
		if _, err := io.ReadFull(br, fwd); err != nil {
			return
		}
	}
	// What the server behind it reads of that.
	bchunked, _ := teOf(head, f.back)
	need := cl
	if bchunked {
		if n := chunkedLen(fwd); n == -1 {
			need = len(fwd) + 1
		} else {
			need = len(fwd)
		}
	}
	if need > len(fwd) {
		time.Sleep(f.wait)
		f.occupy()
		answer(504, "gateway timeout")
		return
	}
	answer(200, "ok")
}

func TestSmuggling(t *testing.T) {
	old := [4]time.Duration{smuggleWait, smuggleSlow, smuggleFast, smuggleRecovery}
	smuggleWait, smuggleSlow, smuggleFast, smuggleRecovery = 2*time.Second, 400*time.Millisecond, 200*time.Millisecond, 5*time.Second
	t.Cleanup(func() { smuggleWait, smuggleSlow, smuggleFast, smuggleRecovery = old[0], old[1], old[2], old[3] })
	wait := 600 * time.Millisecond
	tests := []struct {
		name string
		site fakeDesync
		want string
	}{
		{"CL.TE through a vertical tab (CVE-2019-18277)", fakeDesync{front: "te", back: "lenient", wait: wait}, "[CL.TE a vertical tab before the value]"},
		{"TE.CL", fakeDesync{front: "te", back: "cl", wait: wait}, "[TE.CL as written]"},
		{"both read chunks", fakeDesync{front: "te", back: "te", wait: wait}, "[]"},
		// Apache, alone: it waits on the unterminated "X" line, and reads
		// the whole chunked body at once.
		{"a server alone reading chunks", fakeDesync{front: "alone", back: "te", wait: wait}, "[]"},
		{"the front end refuses odd headers", fakeDesync{front: "reject", back: "lenient", wait: wait}, "[]"},
		{"every POST slow", fakeDesync{front: "te", back: "lenient", slow: true, wait: wait}, "[]"},
		{"CL.TE, one busy worker", fakeDesync{front: "te", back: "lenient", wait: wait, busy: 1500 * time.Millisecond}, "[CL.TE a vertical tab before the value]"},
		{"a request that leaves the worker busy", fakeDesync{front: "te", back: "te", wait: wait, busy: 1500 * time.Millisecond, stick: "\x0c"}, "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := enginetest.Run(t, tt.site.serve(t), engine.Intrusive, Smuggling{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleSmuggling {
					got = append(got, f.Evidence.Data["type"]+" "+f.Evidence.Data["transfer_encoding"])
				}
			}
			if fmt.Sprint(got) != tt.want {
				t.Errorf("got %v, want %s", got, tt.want)
			}
		})
	}
}
