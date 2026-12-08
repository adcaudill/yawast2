package deser

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Apache Shiro's rememberMe cookie is a Java serialized PrincipalCollection,
// AES-encrypted with a key that was the same in every installation until
// 1.2.5 (CVE-2016-4437), and is still often a published one: whoever has
// the key can send any object to be deserialized. A random rememberMe gets
// "rememberMe=deleteMe" from Shiro; an empty SimplePrincipalCollection
// encrypted with the site's key is decrypted and deserialized without
// complaint, so no deleteMe. That shows the key, and the deserialization,
// with an object that does nothing.

// shiroEmpty is a serialized, empty
// org.apache.shiro.subject.SimplePrincipalCollection.
const shiroEmpty = "rO0ABXNyADJvcmcuYXBhY2hlLnNoaXJvLnN1YmplY3QuU2ltcGxlUHJpbmNpcGFsQ29sbGVjdGlvbqh/WCXGowhKAwABTAAPcmVhbG1QcmluY2lwYWxzdAAPTGphdmEvdXRpbC9NYXA7eHBwdwEAeA=="

// shiroKeys are published keys: Shiro's default (kPH+...), and keys from
// samples, frameworks, and tutorials that installations copied.
var shiroKeys = []string{
	"kPH+bIxk5D2deZiIxcaaaA==", "4AvVhmFLUs0KTA3Kprsdag==", "Z3VucwAAAAAAAAAAAAAAAA==", "fCq+/xW488hMTCD+cmJ3aQ==",
	"0AvVhmFLUs0KTA3Kprsdag==", "1AvVhdsgUs0FSA3SDFAdag==", "1QWLxg+NYmxraMoxAXu/Iw==", "25BsmdYwjnfcWmnhAciDDg==",
	"2AvVhdsgUs0FSA3SDFAdag==", "3AvVhmFLUs0KTA3Kprsdag==", "3JvYhmBLUs0ETA5Kprsdag==", "r0e3c16IdVkouZgk1TKVMg==",
	"5aaC5qKm5oqA5pyvAAAAAA==", "5AvVhmFLUs0KTA3Kprsdag==", "6AvVhmFLUs0KTA3Kprsdag==", "6NfXkC7YVCV5DASIrEm1Rg==",
	"6ZmI6I2j5Y+R5aSn5ZOlAA==", "cmVtZW1iZXJNZQAAAAAAAA==", "7AvVhmFLUs0KTA3Kprsdag==", "8AvVhmFLUs0KTA3Kprsdag==",
	"8BvVhmFLUs0KTA3Kprsdag==", "9AvVhmFLUs0KTA3Kprsdag==", "OUHYQzxQ/W9e/UjiAGu6rg==", "a3dvbGVudGlkZWVlZQAAAA==",
	"aU1pcmFjbGVpTWlyYWNsZQ==", "bWljcm9zAAAAAAAAAAAAAA==", "bWluZS1hc3NldC1rZXk6QQ==", "bXRvbnMAAAAAAAAAAAAAAA==",
	"ZUdsaGJuSmxibVI2ZHc9PQ==", "wGiHplamyXlVB11UXWol8g==", "U3ByaW5nQmxhZGUAAAAAAA==", "MTIzNDU2Nzg5MGFiY2RlZg==",
	"L7RioUULEFhRyxM7a2R/Yg==", "a2VlcE9uR29pbmdBbmRGaQ==", "WcfHGU25gNnTxTlmJMeSpw==", "OY//C4rhfwNxCQAQCrQQ1Q==",
	"5J7bIJIV0LQSN3c9LPitBQ==", "f/SY5TIve5WWzT4aQlABJA==", "bya2HkYo57u6fWh5theAWw==", "WuB+y2gcHRnY2Lg9+Aqmqg==",
}

// shiroEncrypt encrypts data as Shiro does: AES-CBC with PKCS#5 padding (to
// 1.4.1) or AES-GCM (1.4.2 on), a random IV first.
func shiroEncrypt(key, data []byte, gcm bool) string {
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	if gcm {
		g, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			return ""
		}
		return base64.StdEncoding.EncodeToString(g.Seal(iv, iv, data, nil))
	}
	pad := aes.BlockSize - len(data)%aes.BlockSize
	padded := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(append(iv, out...))
}

// deletesRememberMe reports whether Shiro asked the browser to delete
// rememberMe: what it does with one it can't decrypt or deserialize.
func deletesRememberMe(ex *httpx.Exchange) bool {
	for _, c := range ex.Response.Header.Values("Set-Cookie") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c)), "rememberme=deleteme") {
			return true
		}
	}
	return false
}

// maxShiroBases bounds the directories the rememberMe probe is sent to.
const maxShiroBases = 20

// shiroBases are where a Shiro filter may answer: the target, and the
// directory of each page found (an application deployed at /app/), the
// target first.
func shiroBases(env *engine.Env) []string {
	seen := map[string]bool{}
	var out []string
	add := func(u *url.URL) {
		d := *u
		d.Path, d.RawQuery, d.Fragment, d.RawPath = d.Path[:strings.LastIndexByte(d.Path, '/')+1], "", "", ""
		if d.Path == "" {
			d.Path = "/"
		}
		if k := d.String(); !seen[k] && len(out) < maxShiroBases {
			seen[k] = true
			out = append(out, k)
		}
	}
	add(env.Target)
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.URL.Host == env.Target.Host {
			add(ex.Request.URL)
		}
	}
	return out
}

// shiro sends a random rememberMe to each base; where Shiro answers with
// deleteMe, it tries the published keys.
func shiro(ctx context.Context, env *engine.Env) *finding.Finding {
	for _, base := range shiroBases(env) {
		if ctx.Err() != nil {
			return nil
		}
		if f := shiroAt(ctx, env, base); f != nil {
			return f
		}
	}
	return nil
}

func shiroAt(ctx context.Context, env *engine.Env, target string) *finding.Finding {
	get := func(val string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(httpx.WithSession(ctx, nil), http.MethodGet, target, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("Cookie", "rememberMe="+val)
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	probe := get(strings.ToLower(inject.Letters(16)))
	if probe == nil || !deletesRememberMe(probe) {
		return nil
	}
	empty, _ := base64.StdEncoding.DecodeString(shiroEmpty)
	for _, k := range shiroKeys {
		key, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(key) != 16 {
			continue
		}
		for _, gcm := range []bool{false, true} {
			if err := ctx.Err(); err != nil {
				return nil
			}
			ex := get(shiroEncrypt(key, empty, gcm))
			if ex == nil || deletesRememberMe(ex) {
				continue
			}
			// Once more, to rule out chance.
			again := get(shiroEncrypt(key, empty, gcm))
			if again == nil || deletesRememberMe(again) {
				continue
			}
			mode := "AES-CBC (Shiro before 1.4.2)"
			if gcm {
				mode = "AES-GCM (Shiro 1.4.2 and later)"
			}
			ev := ex.Evidence()
			ev.Payload = "rememberMe=" + mode + "(" + k + ", an empty SimplePrincipalCollection)"
			ev.Data = map[string]string{
				"format":    "Apache Shiro rememberMe: Java serialization, " + mode,
				"language":  "Java",
				"in":        "cookie rememberMe",
				"key":       k,
				"technique": "the cookie's encryption key is a published one",
				"shown": "a random rememberMe was answered with rememberMe=deleteMe; an empty SimplePrincipalCollection " +
					"encrypted with " + k + " wasn't (twice): Shiro decrypted and deserialized it",
			}
			if k == shiroKeys[0] {
				ev.Data["cve"] = "CVE-2016-4437 (Shiro's default key, before 1.2.5)"
			}
			ev.Related = []finding.Exchange{probe.Exchange("A random rememberMe: deleteMe")}
			return &finding.Finding{RuleID: ruleConfirmed, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: target, Method: http.MethodGet, Parameter: "rememberMe", ParameterIn: string(inject.LocCookie)},
				Evidence: ev}
		}
	}
	env.Note("Apache Shiro's rememberMe is in use at " + target + " (it deletes a random one), with none of the " +
		"published keys yawast tries")
	return nil
}
