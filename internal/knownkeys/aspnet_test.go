package knownkeys

import (
	"encoding/base64"
	"strings"
	"testing"
)

// ViewStates signed with each known key (k0, k1): legacy mode with
// HMAC-SHA1 and HMAC-SHA256, and 4.5 mode for /Default.aspx (generator
// CA0B0334). badsecrets, an independent implementation built against IIS,
// identified every one's key and mode, so both implementations agree.
func TestViewStateKey(t *testing.T) {
	for _, tt := range []struct{ name, state string }{
		{"k0-legacy20", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp376piWwdPipu2ABF8gsMQgelCRQ=="},
		{"k0-legacy32", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoTqrhW/udhqn2B5++o6DANm/4Qd+r+bHQYkmTGWFwBew=="},
		{"k0-net45", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoEYNsDbe1wMaaIziOEPa96EeShwVkoJKUhs61rcO8lzA=="},
		{"k1-legacy20", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo6nla6iWYj2G5UWGzueODNUqdGFw=="},
		{"k1-legacy32", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXof/Jn2QZDcRVhRXw0QZSSHbdb4WOWTdQ2+qD+mhzmDtg=="},
		{"k1-net45", "/wEFXnlhd2FzdC10ZXN0LXZpZXdzdGF0ZS0wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp1Gweb7fbJcIBETPtmI216DtdrBIg4kpQ+lYq8f7gCSA=="},
	} {
		d, _ := base64.StdEncoding.DecodeString(tt.state)
		macLen := 32
		if strings.HasSuffix(tt.name, "legacy20") {
			macLen = 20
		}
		k, mode, ok := ViewStateKey(d, macLen, ViewStatePage{Generator: "CA0B0334", Path: "/Default.aspx"})
		want := ASPNetKeys[int(tt.name[1]-'0')].Validation
		if !ok || k.Validation != want {
			t.Errorf("%s: %v %s", tt.name, ok, mode)
		}
		if strings.Contains(tt.name, "net45") != strings.HasPrefix(mode, "ASP.NET 4.5") {
			t.Errorf("%s: mode %s", tt.name, mode)
		}
		// Another page's purposes, or another generator, don't verify.
		if _, _, ok := ViewStateKey(d, macLen, ViewStatePage{Generator: "0000ABCD", Path: "/Other.aspx"}); ok {
			t.Errorf("%s: verified for another page", tt.name)
		}
	}
}
