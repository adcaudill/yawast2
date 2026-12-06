package apidesc

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// asmx is a .NET ASMX-style service: document/literal, wrapped, with SOAP
// 1.1 and 1.2 ports.
const asmx = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:s="http://www.w3.org/2001/XMLSchema"
  xmlns:tns="http://example.com/inventory" targetNamespace="http://example.com/inventory">
  <wsdl:types>
    <s:schema elementFormDefault="qualified" targetNamespace="http://example.com/inventory">
      <s:element name="GetItem"><s:complexType><s:sequence>
        <s:element name="id" type="s:int"/><s:element name="warehouse" type="s:string"/>
      </s:sequence></s:complexType></s:element>
      <s:element name="UpdateStock"><s:complexType><s:sequence>
        <s:element name="item" type="tns:Item"/>
      </s:sequence></s:complexType></s:element>
      <s:complexType name="Item"><s:sequence>
        <s:element name="sku" type="s:string"/><s:element name="count" type="s:int"/>
        <s:element name="kind"><s:simpleType><s:restriction base="s:string">
          <s:enumeration value="widget"/><s:enumeration value="gadget"/></s:restriction></s:simpleType></s:element>
      </s:sequence></s:complexType>
    </s:schema>
  </wsdl:types>
  <wsdl:message name="GetItemSoapIn"><wsdl:part name="parameters" element="tns:GetItem"/></wsdl:message>
  <wsdl:message name="UpdateStockSoapIn"><wsdl:part name="parameters" element="tns:UpdateStock"/></wsdl:message>
  <wsdl:portType name="InventorySoap">
    <wsdl:operation name="GetItem"><wsdl:input message="tns:GetItemSoapIn"/></wsdl:operation>
    <wsdl:operation name="UpdateStock"><wsdl:input message="tns:UpdateStockSoapIn"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="InventorySoap" type="tns:InventorySoap">
    <soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetItem"><soap:operation soapAction="http://example.com/inventory/GetItem" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input></wsdl:operation>
    <wsdl:operation name="UpdateStock"><soap:operation soapAction="http://example.com/inventory/UpdateStock" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input></wsdl:operation>
  </wsdl:binding>
  <wsdl:binding name="InventorySoap12" type="tns:InventorySoap">
    <soap12:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetItem"><soap12:operation soapAction="http://example.com/inventory/GetItem" style="document"/>
      <wsdl:input><soap12:body use="literal"/></wsdl:input></wsdl:operation>
    <wsdl:operation name="UpdateStock"><soap12:operation soapAction="http://example.com/inventory/UpdateStock" style="document"/>
      <wsdl:input><soap12:body use="literal"/></wsdl:input></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="Inventory">
    <wsdl:port name="InventorySoap12" binding="tns:InventorySoap12"><soap12:address location="http://inv.internal/Inventory.asmx"/></wsdl:port>
    <wsdl:port name="InventorySoap" binding="tns:InventorySoap"><soap:address location="http://inv.internal/Inventory.asmx"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>`

// rpc is an RPC/encoded service, as PHP's SoapServer documents often are.
const rpc = `<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:tns="urn:accounts" targetNamespace="urn:accounts" name="Accounts">
  <message name="lookupRequest"><part name="username" type="xsd:string"/><part name="limit" type="xsd:int"/></message>
  <portType name="AccountsPort"><operation name="lookup"><input message="tns:lookupRequest"/></operation></portType>
  <binding name="AccountsBinding" type="tns:AccountsPort">
    <soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="lookup"><soap:operation soapAction="urn:accounts#lookup"/>
      <input><soap:body use="encoded" namespace="urn:accounts" encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"/></input>
    </operation>
  </binding>
  <service name="AccountsService"><port name="AccountsPort" binding="tns:AccountsBinding">
    <soap:address location="/soap/accounts.php"/></port></service>
</definitions>`

func points(t *testing.T, w *WSDL) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, p := range w.Points {
		got[p.Source+" "+p.Name] = p.Value
	}
	return got
}

func TestWSDLDocumentLiteral(t *testing.T) {
	doc, _ := url.Parse("https://shop.example.com/Inventory.asmx?wsdl")
	w, err := ParseWSDL(doc, []byte(asmx), nil)
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "Inventory" || w.Operations != 2 || len(w.Endpoints) != 2 {
		t.Errorf("parsed: %+v", w)
	}
	got := points(t, w)
	t.Logf("points: %v", got)
	if len(w.Points) != 5 {
		t.Errorf("%d points, want 5 (GetItem id, warehouse; UpdateStock sku, count, kind)", len(w.Points))
	}
	p := w.Points[0]
	body := string(p.XML)
	// The document names an internal host: endpoints move to the document's.
	if fmt.Sprint(w.Moved) != "[http://inv.internal http://inv.internal]" {
		t.Errorf("moved: %v", w.Moved)
	}
	if p.URL.String() != "https://shop.example.com/Inventory.asmx" || p.Method != "POST" || !strings.HasPrefix(p.XMLType, "text/xml") ||
		p.Header.Get("SOAPAction") != `"http://example.com/inventory/GetItem"` || !p.ReadOnly {
		t.Errorf("point: %+v", p)
	}
	if !strings.Contains(body, `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">`) ||
		!strings.Contains(body, `<m:GetItem xmlns:m="http://example.com/inventory"><m:id xmlns:m="http://example.com/inventory">1</m:id>`) {
		t.Errorf("envelope: %s", body)
	}
	for _, q := range w.Points {
		if strings.Contains(q.Source, "UpdateStock") && q.ReadOnly {
			t.Error("UpdateStock is not read-only")
		}
	}
	if !strings.Contains(string(w.Points[len(w.Points)-1].XML), ">widget<") {
		t.Errorf("enumeration sample: %s", w.Points[len(w.Points)-1].XML)
	}
}

func TestWSDLRPCAndRebase(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:8080/")
	w, err := ParseWSDLAt(target, []byte(rpc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if w.Operations != 1 || len(w.Points) != 2 {
		t.Fatalf("parsed: %+v", w)
	}
	p := w.Points[0]
	if p.URL.String() != "http://127.0.0.1:8080/soap/accounts.php" ||
		!strings.Contains(string(p.XML), `<op:lookup xmlns:op="urn:accounts"><username>sample</username><limit>1</limit></op:lookup>`) {
		t.Errorf("point: %s %s", p.URL, p.XML)
	}
	if !p.ReadOnly {
		t.Error("lookup reads")
	}
}

func TestWSDLImports(t *testing.T) {
	// WCF splits the schema out: ?wsdl imports it from ?xsd=xsd0.
	main := strings.Replace(asmx, `<s:schema elementFormDefault="qualified" targetNamespace="http://example.com/inventory">`,
		`<s:schema targetNamespace="http://example.com/inventory/imports"><s:import schemaLocation="Inventory.svc?xsd=xsd0" namespace="http://example.com/inventory"/></s:schema><s:schema elementFormDefault="qualified" targetNamespace="http://example.com/unused">`, 1)
	start := strings.Index(asmx, `<s:schema elementFormDefault`)
	end := strings.Index(asmx, `</s:schema>`) + len(`</s:schema>`)
	xsd := strings.Replace(asmx[start:end], `<s:schema `, `<s:schema xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:tns="http://example.com/inventory" `, 1)
	var fetched []string
	fetch := func(u *url.URL) ([]byte, error) {
		fetched = append(fetched, u.String())
		if strings.HasSuffix(u.String(), "xsd=xsd0") {
			return []byte(xsd), nil
		}
		return nil, errors.New("not found")
	}
	doc, _ := url.Parse("https://shop.example.com/Inventory.svc?wsdl")
	w, err := ParseWSDL(doc, []byte(main), fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched) != 1 || fetched[0] != "https://shop.example.com/Inventory.svc?xsd=xsd0" || len(w.Points) != 5 {
		t.Errorf("fetched %v, %d points", fetched, len(w.Points))
	}
}

func TestIsWSDL(t *testing.T) {
	if !IsWSDL([]byte(asmx)) || !IsWSDL([]byte(rpc)) || IsWSDL([]byte(`<html><body>definitions</body></html>`)) {
		t.Error("IsWSDL")
	}
}
