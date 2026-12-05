package mail

import (
	"bufio"
	"net"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// plainMX serves SMTP without STARTTLS, answering EXPN and refusing relay;
// with greeting set, it sends that instead of 220 and closes.
func plainMX(t *testing.T, greeting string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() {
				defer c.Close()
				w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				if greeting != "" {
					w(greeting)
					return
				}
				w("220 mx ESMTP Exim 4.94")
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.Fields(line + " x")[0]) {
					case "EHLO":
						w("250-mx")
						w("250 SIZE 1000")
					case "EXPN":
						w("250 <a@example.com>")
					case "VRFY":
						w("252 cannot verify")
					case "MAIL":
						w("250 ok")
					case "RCPT":
						w("550 relay not permitted")
					case "QUIT":
						w("221 bye")
						return
					default:
						w("250 ok")
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSMTPPlaintext(t *testing.T) {
	addr := plainMX(t, "")
	rep := enginetest.Run(t, "smtp://"+addr, engine.Intrusive, SMTP{}, OpenRelay{})
	got := rules(rep)
	if strings.Join(got, ",") != ruleSMTPEXPN+","+ruleSMTPNoSTARTTLS {
		t.Errorf("rules %v", got)
	}
	for _, o := range rep.Observations {
		if o.Kind == "mail.smtp" && (o.Data["software"] != "Exim 4.94" || o.Data["starttls"] != "not offered") {
			t.Errorf("observation %+v", o)
		}
	}
}

func TestSMTPRateLimited(t *testing.T) {
	addr := plainMX(t, "421 too many connections from your address")
	rep := enginetest.Run(t, "smtp://"+addr, engine.Safe, SMTP{})
	if len(rep.Findings) != 0 || len(rep.Checks[0].Notes) == 0 || !strings.Contains(rep.Checks[0].Notes[0], "limiting connections") {
		t.Errorf("findings %v checks %+v", rep.Findings, rep.Checks)
	}
}
