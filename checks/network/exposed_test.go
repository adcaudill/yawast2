package network

import (
	"net"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// listen serves greeting (nothing if empty) on a random local port.
func listen(t *testing.T, greeting string) int {
	t.Helper()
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
			if greeting != "" {
				_, _ = c.Write([]byte(greeting))
			}
			go func() {
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_ = c.Close()
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// TestExposedServices: an FTP greeting is certain; a silent database port
// is firm, by its number; an SSH banner where FTP should be isn't FTP.
func TestExposedServices(t *testing.T) {
	ftp := listen(t, "220 (vsFTPd 3.0.5)\r\n")
	redis := listen(t, "")
	notFTP := listen(t, "SSH-2.0-OpenSSH_9.6\r\n")
	saved := exposedServices
	exposedServices = map[int]exposedService{
		ftp:    {"FTP", ruleCleartext, prefix("220")},
		redis:  {"Redis", ruleDatabase, nil},
		notFTP: {"FTP", ruleCleartext, prefix("220")},
	}
	defer func() { exposedServices = saved }()
	var list []wordlist.Port
	for _, p := range []int{ftp, redis, notFTP} {
		list = append(list, wordlist.Port{Number: p, Name: "x", Desc: "x"})
	}
	rep := enginetest.Run(t, "http://127.0.0.1/", engine.Intrusive, Ports{List: list})
	got := map[string]finding.Confidence{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+f.Location.URL] = f.Confidence
	}
	want := map[string]finding.Confidence{
		ruleCleartext + " tcp://127.0.0.1:" + strconv.Itoa(ftp):  finding.ConfidenceCertain,
		ruleDatabase + " tcp://127.0.0.1:" + strconv.Itoa(redis): finding.ConfidenceFirm,
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, c := range want {
		if got[k] != c {
			t.Errorf("%s: %v, want %v (all: %v)", k, got[k], c, got)
		}
	}
}
