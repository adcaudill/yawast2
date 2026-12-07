package network

import (
	"net"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/wordlist"
)

func TestPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	shut := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	list := []wordlist.Port{{Number: open, Name: "test", Desc: "a test service"}, {Number: shut, Name: "gone", Desc: "closed"}}
	rep := enginetest.Run(t, "http://127.0.0.1/", engine.Intrusive, Ports{List: list})
	obs := enginetest.Observations(rep, "network.port")
	if len(obs) != 1 || obs[0].Subject != "127.0.0.1:"+strconv.Itoa(open) || obs[0].Value != "test" {
		t.Errorf("open ports: %+v", obs)
	}
	if n := len(wordlist.Ports()); n != 999 {
		t.Errorf("embedded list: %d ports", n)
	}
}
