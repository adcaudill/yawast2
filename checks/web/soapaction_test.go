package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const catalogWSDL = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
  xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:tns="http://acme.test/catalog" targetNamespace="http://acme.test/catalog">
  <wsdl:types><s:schema elementFormDefault="qualified" targetNamespace="http://acme.test/catalog">
    <s:element name="GetProduct"><s:complexType><s:sequence><s:element name="id" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="GetProductResponse"><s:complexType><s:sequence><s:element name="GetProductResult" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="ListOrders"><s:complexType><s:sequence><s:element name="customer" type="s:string"/></s:sequence></s:complexType></s:element>
    <s:element name="ListOrdersResponse"><s:complexType><s:sequence><s:element name="ListOrdersResult" type="s:string"/></s:sequence></s:complexType></s:element>
  </s:schema></wsdl:types>
  <wsdl:message name="GetProductIn"><wsdl:part name="parameters" element="tns:GetProduct"/></wsdl:message>
  <wsdl:message name="GetProductOut"><wsdl:part name="parameters" element="tns:GetProductResponse"/></wsdl:message>
  <wsdl:message name="ListOrdersIn"><wsdl:part name="parameters" element="tns:ListOrders"/></wsdl:message>
  <wsdl:message name="ListOrdersOut"><wsdl:part name="parameters" element="tns:ListOrdersResponse"/></wsdl:message>
  <wsdl:portType name="CatalogSoap">
    <wsdl:operation name="GetProduct"><wsdl:input message="tns:GetProductIn"/><wsdl:output message="tns:GetProductOut"/></wsdl:operation>
    <wsdl:operation name="ListOrders"><wsdl:input message="tns:ListOrdersIn"/><wsdl:output message="tns:ListOrdersOut"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="CatalogSoap" type="tns:CatalogSoap"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="GetProduct"><soap:operation soapAction="http://acme.test/catalog/GetProduct" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input><wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>
    <wsdl:operation name="ListOrders"><soap:operation soapAction="http://acme.test/catalog/ListOrders" style="document"/>
      <wsdl:input><soap:body use="literal"/></wsdl:input><wsdl:output><soap:body use="literal"/></wsdl:output></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="Catalog"><wsdl:port name="CatalogSoap" binding="tns:CatalogSoap"><soap:address location="http://acme.test/catalog.asmx"/></wsdl:port></wsdl:service>
</wsdl:definitions>`

var bodyOp = regexp.MustCompile(`<soap:Body>\s*<(?:\w+:)?(\w+)[\s>]`)

// soapServer answers the catalog's operations: dispatching by the body
// (ignoring SOAPAction), by SOAPAction, or refusing a mismatch.
func soapServer(mode string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m := bodyOp.FindStringSubmatch(string(b))
		if m == nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		op, action := m[1], strings.Trim(r.Header.Get("SOAPAction"), `"`)
		actionOp := action[strings.LastIndex(action, "/")+1:]
		run := op
		switch mode {
		case "by-action":
			run = actionOp
		case "strict":
			if actionOp != op {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>`+
					`<faultcode>soap:Client</faultcode><faultstring>SOAPAction does not match the body</faultstring></soap:Fault></soap:Body></soap:Envelope>`)
				return
			}
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		fmt.Fprintf(w, `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>`+
			`<%sResponse xmlns="http://acme.test/catalog"><%sResult>%s data</%sResult></%sResponse></soap:Body></soap:Envelope>`,
			run, run, run, run, run)
	})
}

func TestSOAPActionSpoofing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ mode, want string }{
		{"by-body", "the body's operation ran: the action is ignored"},
		{"by-action", "the action's operation ran: the body is ignored"},
		{"strict", ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(soapServer(c.mode))
			defer srv.Close()
			u, _ := url.Parse(srv.URL + "/catalog.asmx?wsdl")
			w, err := apidesc.ParseWSDL(u, []byte(catalogWSDL), nil)
			if err != nil || len(w.Points) == 0 {
				t.Fatalf("WSDL: %v %v", err, w)
			}
			rep := enginetest.Run(t, srv.URL+"/catalog.asmx", engine.Safe, enginetest.Seed{Points: w.Points}, SOAPAction{})
			fs := enginetest.Find(rep, ruleSOAPActionSpoof)
			got := ""
			if len(fs) == 1 {
				got = fs[0].Evidence.Data["behavior"]
			}
			if got != c.want || len(fs) > 1 {
				t.Errorf("got %q (%d findings), want %q", got, len(fs), c.want)
			}
		})
	}
}
