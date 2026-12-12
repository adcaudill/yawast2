package inject

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// OOBProbe holds the request that carried an out-of-band payload, for its
// finding: the interaction can be reported (from another goroutine) while,
// or long after, the check sends it.
type OOBProbe struct {
	ex atomic.Pointer[httpx.Exchange]
}

// Sent records the exchange that carried the payload.
func (p *OOBProbe) Sent(ex *httpx.Exchange) {
	if ex != nil {
		p.ex.Store(ex)
	}
}

// Exchange is the exchange that carried the payload, if it was sent.
func (p *OOBProbe) Exchange() *httpx.Exchange { return p.ex.Load() }

// OOBConfidence is how sure an out-of-band hit is: certain when the target
// connected (HTTP, LDAP, SMTP: it acted on the payload), firm when it only
// looked the host up (a resolver along the way, a validator checking the
// name, or egress blocked after the lookup).
func OOBConfidence(is []oob.Interaction) finding.Confidence {
	for _, i := range is {
		if !strings.EqualFold(i.Protocol, "dns") {
			return finding.ConfidenceCertain
		}
	}
	return finding.ConfidenceFirm
}

// OOBEvidence is the evidence of an out-of-band hit: the request that
// carried the payload, and what reached the server (each protocol, from
// where, and the first request in full).
func OOBEvidence(probe *OOBProbe, payload string, is []oob.Interaction, data map[string]string) finding.Evidence {
	var ev finding.Evidence
	if ex := probe.Exchange(); ex != nil {
		ev = ex.Evidence()
	}
	ev.Payload = payload
	if data == nil {
		data = map[string]string{}
	}
	var seen []string
	var first oob.Interaction
	for _, i := range is {
		k := fmt.Sprintf("%s from %s", strings.ToUpper(i.Protocol), i.RemoteAddress)
		if !slices.Contains(seen, k) {
			seen = append(seen, k)
		}
		if first.Protocol == "" || (strings.EqualFold(first.Protocol, "dns") && !strings.EqualFold(i.Protocol, "dns")) {
			first = i
		}
	}
	data["technique"] = "out-of-band"
	data["interactions"] = strings.Join(seen, ", ")
	if len(is) > 0 {
		data["oob_host"] = is[0].FullID
		data["first_seen"] = is[0].Timestamp.UTC().Format("2006-01-02T15:04:05Z")
	}
	if first.RawRequest != "" && !strings.EqualFold(first.Protocol, "dns") {
		data["oob_request"] = strings.ToValidUTF8(first.RawRequest[:min(len(first.RawRequest), 1024)], "")
	}
	ev.Data = data
	ev.Highlight = first.FullID
	return ev
}
