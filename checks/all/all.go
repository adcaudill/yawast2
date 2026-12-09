// Package all links every built-in check into the binary. Import it for its
// side effects; adding a new check package means adding it here.
package all

import (
	_ "github.com/adcaudill/yawast2/checks/apps"
	_ "github.com/adcaudill/yawast2/checks/auth"
	_ "github.com/adcaudill/yawast2/checks/discovery"
	_ "github.com/adcaudill/yawast2/checks/dns"
	_ "github.com/adcaudill/yawast2/checks/inject/cmdi"
	_ "github.com/adcaudill/yawast2/checks/inject/code"
	_ "github.com/adcaudill/yawast2/checks/inject/crlf"
	_ "github.com/adcaudill/yawast2/checks/inject/csti"
	_ "github.com/adcaudill/yawast2/checks/inject/deser"
	_ "github.com/adcaudill/yawast2/checks/inject/dom"
	_ "github.com/adcaudill/yawast2/checks/inject/ldapi"
	_ "github.com/adcaudill/yawast2/checks/inject/nosqli"
	_ "github.com/adcaudill/yawast2/checks/inject/redirect"
	_ "github.com/adcaudill/yawast2/checks/inject/redos"
	_ "github.com/adcaudill/yawast2/checks/inject/sqli"
	_ "github.com/adcaudill/yawast2/checks/inject/ssti"
	_ "github.com/adcaudill/yawast2/checks/inject/traversal"
	_ "github.com/adcaudill/yawast2/checks/inject/xmlinj"
	_ "github.com/adcaudill/yawast2/checks/inject/xss"
	_ "github.com/adcaudill/yawast2/checks/inject/xxe"
	_ "github.com/adcaudill/yawast2/checks/mail"
	_ "github.com/adcaudill/yawast2/checks/network"
	_ "github.com/adcaudill/yawast2/checks/passwordpolicy"
	_ "github.com/adcaudill/yawast2/checks/privacy"
	_ "github.com/adcaudill/yawast2/checks/recon"
	_ "github.com/adcaudill/yawast2/checks/software"
	_ "github.com/adcaudill/yawast2/checks/tls"
	_ "github.com/adcaudill/yawast2/checks/web"
)
