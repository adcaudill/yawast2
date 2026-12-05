package mailx

import "strings"

// providers map MX host name suffixes to hosted mail services. Their TLS
// configuration is the provider's, not the domain owner's.
var providers = []struct{ suffix, name string }{
	{".google.com", "Google Workspace"},
	{".googlemail.com", "Google Workspace"},
	{".mail.protection.outlook.com", "Microsoft 365"},
	{".outlook.com", "Microsoft"},
	{".pphosted.com", "Proofpoint"},
	{".ppe-hosted.com", "Proofpoint Essentials"},
	{".mimecast.com", "Mimecast"},
	{".mimecast.co.za", "Mimecast"},
	{".messagelabs.com", "Broadcom Email Security"},
	{".barracudanetworks.com", "Barracuda"},
	{".iphmx.com", "Cisco Secure Email"},
	{".zoho.com", "Zoho Mail"},
	{".zoho.eu", "Zoho Mail"},
	{".messagingengine.com", "Fastmail"},
	{".protonmail.ch", "Proton Mail"},
	{".icloud.com", "iCloud Mail"},
	{".yahoodns.net", "Yahoo"},
	{".mailgun.org", "Mailgun"},
	{".sendgrid.net", "SendGrid"},
	{".amazonaws.com", "Amazon SES"},
	{".secureserver.net", "GoDaddy"},
	{".emailsrvr.com", "Rackspace Email"},
	{".hornetsecurity.com", "Hornetsecurity"},
	{".forwardemail.net", "Forward Email"},
	{".improvmx.com", "ImprovMX"},
	{".mxrouting.net", "MXroute"},
	{".yandex.net", "Yandex"},
	{".mail.ru", "Mail.ru"},
	{".ovh.net", "OVHcloud"},
	{".ionos.com", "IONOS"},
	{".kundenserver.de", "IONOS"},
}

// Provider returns the hosted mail service that runs mx, or "".
func Provider(mx string) string {
	mx = "." + strings.TrimSuffix(strings.ToLower(mx), ".")
	for _, p := range providers {
		if strings.HasSuffix(mx, p.suffix) {
			return p.name
		}
	}
	return ""
}
