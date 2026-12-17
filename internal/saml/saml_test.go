package saml

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// signedResponse is a response whose assertion an IdP key (one goxmldsig
// makes up) signs, the signature after the Issuer, as IdPs place it.
func signedResponse(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	const resp = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0">` +
		`<saml:Issuer>https://idp.example</saml:Issuer>` +
		`<saml:Assertion ID="_a1" Version="2.0"><saml:Issuer>https://idp.example</saml:Issuer>` +
		`<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>` +
		"\n<saml:Conditions/></saml:Assertion></samlp:Response>"
	ks := dsig.RandomKeyStoreForTest()
	_, der, _ := ks.GetKeyPair()
	cert, _ := x509.ParseCertificate(der)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(resp); err != nil {
		t.Fatal(err)
	}
	a := doc.Root().SelectElement("Assertion")
	a.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	ctx := dsig.NewDefaultSigningContext(ks)
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(a)
	if err != nil {
		t.Fatal(err)
	}
	doc.Root().InsertChildAt(a.Index(), signed)
	doc.Root().RemoveChild(a)
	out, _ := doc.WriteToBytes()
	return signatureAfterIssuer(out), cert
}

// verify checks the first assertion's signature with cert (or, with nil,
// the certificate the signature carries), as a service provider would.
func verify(t *testing.T, xml []byte, cert *x509.Certificate) error {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xml); err != nil {
		t.Fatal(err)
	}
	var a *etree.Element
	for _, el := range doc.FindElements("//*") {
		if el.Tag == "Assertion" && el.SelectElement("Signature") != nil {
			a = el
			break
		}
	}
	if a == nil {
		t.Fatal("no signed assertion")
	}
	if cert == nil {
		der, _ := base64.StdEncoding.DecodeString(doc.FindElement("//X509Certificate").Text())
		cert, _ = x509.ParseCertificate(der)
	}
	_, err := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}}).Validate(a)
	return err
}

func TestDecode(t *testing.T) {
	xml, cert := signedResponse(t)
	if err := verify(t, xml, cert); err != nil {
		t.Fatalf("the genuine response doesn't verify: %v", err)
	}
	enc := Encode(xml)
	got, err := Decode(enc[:10] + "\r\n" + enc[10:])
	if err != nil || !bytes.Equal(got, xml) {
		t.Fatalf("Decode: %v", err)
	}
	if _, err := Decode(base64.StdEncoding.EncodeToString([]byte("<html/>"))); err == nil {
		t.Fatal("Decode took a non-SAML document")
	}
	if NameID(xml) != "alice@example.com" {
		t.Fatalf("NameID = %q", NameID(xml))
	}
}

func TestStripAndSetNameID(t *testing.T) {
	xml, _ := signedResponse(t)
	out := SetNameID(StripSignatures(xml), "x<y@example.com")
	if bytes.Contains(out, []byte("Signature")) {
		t.Fatal("a signature is left")
	}
	if NameID(out) != "x<y@example.com" || !bytes.Contains(out, []byte("x&lt;y@example.com")) {
		t.Fatalf("NameID = %q", NameID(out))
	}
}

func TestSelfSigned(t *testing.T) {
	xml, idp := signedResponse(t)
	out, err := SelfSigned(xml, "yawast-saml-1@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if NameID(out) != "yawast-saml-1@example.com" {
		t.Fatalf("NameID = %q", NameID(out))
	}
	if err := verify(t, out, nil); err != nil {
		t.Fatalf("doesn't verify with the certificate it carries: %v", err)
	}
	if err := verify(t, out, idp); err == nil {
		t.Fatal("verifies with the IdP's certificate")
	}
	s, e, _ := assertion(out)
	a := string(out[s:e])
	if strings.Index(a, "Signature") < strings.Index(a, "</saml:Issuer>") {
		t.Fatal("the signature isn't after the Issuer")
	}
}

func TestWrapped(t *testing.T) {
	xml, idp := signedResponse(t)
	w := Wrapped(xml, "yawast-saml-2@example.com")
	if len(w) != 3 {
		t.Fatalf("%d forgeries", len(w))
	}
	for how, out := range w {
		if n := bytes.Count(out, []byte("<saml:Assertion ")); n != 2 {
			t.Errorf("%s: %d assertions", how, n)
		}
		if !bytes.Contains(out, []byte("yawast-saml-2@example.com")) || !bytes.Contains(out, []byte(`ID="_a1"`)) {
			t.Errorf("%s: the forged or the signed assertion is missing", how)
		}
		if err := verify(t, out, idp); err != nil && how != "the signed assertion inside the forged one" {
			t.Errorf("%s: the signed assertion no longer verifies: %v", how, err)
		}
	}
	if NameID(w["forged assertion before the signed one"]) != "yawast-saml-2@example.com" {
		t.Error("the forged assertion isn't first")
	}
}

func TestCommentInNameID(t *testing.T) {
	xml, idp := signedResponse(t)
	out, cut, ok := CommentInNameID(xml)
	if !ok || cut != "alice" || !bytes.Contains(out, []byte("alice<!---->@example.com")) {
		t.Fatalf("CommentInNameID = %q %v", cut, ok)
	}
	if err := verify(t, out, idp); err != nil {
		t.Fatalf("the signature no longer verifies: %v", err)
	}
}

func TestForged(t *testing.T) {
	if f := Forged("alice@example.com"); !strings.HasPrefix(f, "yawast-saml-") || !strings.HasSuffix(f, "@example.com") {
		t.Fatal(f)
	}
	if f := Forged("alice"); strings.Contains(f, "@") {
		t.Fatal(f)
	}
}

func TestDecodeEncrypted(t *testing.T) {
	x := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>`
	if _, err := Decode(base64.StdEncoding.EncodeToString([]byte(x))); !errors.Is(err, ErrEncrypted) {
		t.Fatalf("Decode = %v", err)
	}
}
